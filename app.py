import os, re, time, hashlib, ipaddress, threading
import html as _html
from datetime import datetime, timezone
import requests, phonenumbers
from phonenumbers import geocoder, carrier, PhoneNumberType
from phonenumbers import timezone as pn_tz
from flask import Flask, jsonify, request, render_template, Response

app = Flask(__name__)
try:
    from flask_compress import Compress
    Compress(app)
except ImportError:
    pass

S = requests.Session()
UA = {"User-Agent": "NEXUS-OSINT/1.0"}
TIMEOUT = 15

# ---------- İstek sınırı ----------
_hits, _lock, LIMIT = {}, threading.Lock(), 90


@app.before_request
def rate_limit():
    if not request.path.startswith("/api/"):
        return None
    ip = (request.headers.get("x-forwarded-for", "").split(",")[0].strip() or request.remote_addr or "?")
    uc = request.path == "/api/usercheck"
    key, lim, now = (ip, uc), (300 if uc else LIMIT), time.time()
    with _lock:
        arr = [t for t in _hits.get(key, []) if now - t < 60]
        if len(arr) >= lim:
            _hits[key] = arr
            return jsonify({"error": "Çok fazla istek, biraz bekle."}), 429
        arr.append(now)
        _hits[key] = arr
        if len(_hits) > 2000:
            _hits.clear()
    return None


# ---------- Önbellek (10 dk, hatalar saklanmaz) ----------
_cache, TTL = {}, 600


def cached(key, fn):
    now = time.time()
    hit = _cache.get(key)
    if hit and now - hit[0] < TTL:
        return hit[1]
    val = fn()
    if len(_cache) > 800:
        _cache.clear()
    _cache[key] = (now, val)
    return val


# ---------- Yardımcılar ----------
DOMAIN_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$", re.I)
EMAIL_RE = re.compile(r"^[^\s@]{1,64}@[^\s@]+\.[^\s@]+$")


def bad(msg, code=400):
    return jsonify({"error": msg}), code


def valid_domain(d):
    return bool(d) and len(d) <= 253 and DOMAIN_RE.match(d) is not None


def valid_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def get(url, **kw):
    headers = {**UA, **kw.pop("headers", {})}
    return S.get(url, headers=headers, timeout=kw.pop("timeout", TIMEOUT), **kw)


def route(path):
    def deco(fn):
        def w():
            try:
                return fn()
            except requests.RequestException as e:
                return bad("Kaynağa ulaşılamadı: " + e.__class__.__name__, 502)
        w.__name__ = fn.__name__
        return app.route(path)(w)
    return deco


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/health")
def health():
    return "ok"


# ---------- Hudson Rock ----------
HR = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/"


def hudson(kind, param, value):
    def run():
        r = get(HR + "search-by-" + kind, params={param: value})
        r.raise_for_status()
        data = r.json()
        if isinstance(data, dict) and "total" not in data and isinstance(data.get("stealers"), list):
            data["total"] = len(data["stealers"])
        return data
    return cached(("hr", kind, value.lower()), run)


@route("/api/email")
def api_email():
    v = request.args.get("email", "").strip().lower()
    return jsonify(hudson("email", "email", v)) if EMAIL_RE.match(v) else bad("Geçersiz e-posta.")


@route("/api/username")
def api_username():
    v = request.args.get("username", "").strip()
    if not (1 <= len(v) <= 64) or re.search(r"\s", v):
        return bad("Geçersiz kullanıcı adı.")
    return jsonify(hudson("username", "username", v))


@route("/api/domain")
def api_domain():
    v = request.args.get("domain", "").strip().lower()
    return jsonify(hudson("domain", "domain", v)) if valid_domain(v) else bad("Geçersiz domain.")


@route("/api/phone")
def api_phone():
    v = re.sub(r"[\s\-()]", "", request.args.get("phone", "")).strip()
    if not re.fullmatch(r"\+?\d{7,20}", v):
        return bad("Geçersiz telefon.")
    return jsonify(hudson("username", "username", v))


# ---------- XposedOrNot / LeakCheck / Gravatar ----------
@route("/api/breach")
def api_breach():
    v = request.args.get("email", "").strip().lower()
    if not EMAIL_RE.match(v):
        return bad("Geçersiz e-posta.")

    def run():
        r = get("https://api.xposedornot.com/v1/check-email/" + requests.utils.quote(v, safe=""))
        if r.status_code == 404:
            return {"Error": "Not found"}
        r.raise_for_status()
        return r.json()
    return jsonify(cached(("xon", v), run))


@route("/api/leakcheck")
def api_leakcheck():
    v = request.args.get("query", "").strip()
    if "@" in v:
        v = v.lower()
    if not (3 <= len(v) <= 100):
        return bad("En az 3 karakter gir.")

    def run():
        r = get("https://leakcheck.io/api/public", params={"check": v})
        r.raise_for_status()
        return r.json()
    return jsonify(cached(("lc", v), run))


@app.route("/api/gravatar")
def api_gravatar():
    v = request.args.get("email", "").strip().lower()
    if not EMAIL_RE.match(v):
        return bad("Geçersiz e-posta.")
    h = hashlib.md5(v.encode()).hexdigest()
    return jsonify({"hash": h, "url": f"https://www.gravatar.com/avatar/{h}?d=404"})


# ---------- DNS / Mail ----------
def dns_query(name, rtype):
    r = get("https://dns.google/resolve", params={"name": name, "type": rtype})
    r.raise_for_status()
    return r.json()


@route("/api/dns")
def api_dns():
    d = request.args.get("domain", "").strip().lower()
    if not valid_domain(d):
        return bad("Geçersiz domain.")
    return jsonify(cached(("dns", d), lambda: dns_query(d, "A")))


@route("/api/mailrecords")
def api_mailrecords():
    d = request.args.get("domain", "").strip().lower()
    if not valid_domain(d):
        return bad("Geçersiz domain.")

    def txt(name):
        return [a.get("data", "").replace('" "', "").strip('"')
                for a in dns_query(name, "TXT").get("Answer", []) if a.get("type") == 16]

    def run():
        mx = [a.get("data", "") for a in dns_query(d, "MX").get("Answer", []) if a.get("type") == 15]
        spf = next((t for t in txt(d) if t.lower().startswith("v=spf1")), None)
        dmarc = next((t for t in txt("_dmarc." + d) if t.upper().startswith("V=DMARC1")), None)
        return {"domain": d, "mx": mx, "spf": spf, "dmarc": dmarc}
    return jsonify(cached(("mail", d), run))


# ---------- IP (yedekli) ----------
def ip_ipwho(v):
    r = get("https://ipwho.is/" + v)
    r.raise_for_status()
    j = r.json()
    if not j.get("success", True):
        raise ValueError(j.get("message", "ipwho.is hata verdi"))
    c, tz = j.get("connection") or {}, j.get("timezone") or {}
    return {"ip": j.get("ip"), "city": j.get("city"), "region": j.get("region"), "country": j.get("country"),
            "country_name": j.get("country"), "country_code": j.get("country_code"), "postal": j.get("postal"),
            "latitude": j.get("latitude"), "longitude": j.get("longitude"), "timezone": tz.get("id"),
            "asn": c.get("asn"), "org": c.get("org") or c.get("isp"), "hostname": c.get("domain")}


def ip_ipapi(v):
    r = get("http://ip-api.com/json/" + v, params={
        "fields": "status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,reverse,query"})
    r.raise_for_status()
    j = r.json()
    if j.get("status") != "success":
        raise ValueError(j.get("message", "ip-api hata verdi"))
    return {"ip": j.get("query"), "city": j.get("city"), "region": j.get("regionName"), "country": j.get("country"),
            "country_name": j.get("country"), "country_code": j.get("countryCode"), "postal": j.get("zip"),
            "latitude": j.get("lat"), "longitude": j.get("lon"), "timezone": j.get("timezone"),
            "asn": j.get("as"), "org": j.get("org") or j.get("isp"), "hostname": j.get("reverse") or None}


def lookup_ip(v):
    errs = []
    for fn in (ip_ipwho, ip_ipapi):
        try:
            return fn(v)
        except (requests.RequestException, ValueError) as e:
            errs.append(f"{fn.__name__}: {e}")
    raise RuntimeError("; ".join(errs))


@app.route("/api/ip")
def api_ip():
    v = request.args.get("ip", "").strip()
    if not valid_ip(v):
        return bad("Geçersiz IP.")
    o = ipaddress.ip_address(v)
    if o.is_private or o.is_loopback or o.is_link_local or o.is_reserved:
        return bad("Bu özel/yerel bir IP adresi; internette konumu yok.")
    try:
        return jsonify(cached(("ip", v), lambda: lookup_ip(v)))
    except RuntimeError as e:
        return bad("IP sorgusu başarısız: " + str(e), 502)


# ---------- Discord ----------
NITRO = {1: "Nitro Classic", 2: "Nitro", 3: "Nitro Basic"}


@app.route("/api/discord")
def api_discord():
    uid = request.args.get("id", "").strip()
    if not re.fullmatch(r"\d{17,20}", uid):
        return bad("Geçersiz Discord ID.")
    created = datetime.fromtimestamp(((int(uid) >> 22) + 1420070400000) / 1000, tz=timezone.utc)
    days = (datetime.now(timezone.utc) - created).days

    def fetch():
        r = get(f"https://japi.rest/discord/v1/user/{uid}")
        r.raise_for_status()
        return (r.json() or {}).get("data") or {}
    try:
        d = cached(("dc", uid), fetch)
    except Exception:
        d = {}

    def cdn(kind, h):
        if not h:
            return None
        return h if str(h).startswith("http") else f"https://cdn.discordapp.com/{kind}/{uid}/{h}.png?size=256"

    badges = d.get("public_flags_array") or d.get("badges") or []
    badges = [str(b if not isinstance(b, dict) else b.get("name", b)) for b in badges][:30]
    return jsonify({"id": uid, "created_at": created.isoformat(), "age_days": days,
                    "age_years": round(days / 365.25, 1),
                    "profile": {"username": d.get("username"), "global_name": d.get("global_name"),
                                "discriminator": d.get("discriminator"),
                                "avatar_url": d.get("avatarURL") or d.get("avatar_url") or cdn("avatars", d.get("avatar")),
                                "banner_url": d.get("bannerURL") or d.get("banner_url") or cdn("banners", d.get("banner")),
                                "bot": bool(d.get("bot")), "badges": badges,
                                "accent_color": d.get("accent_color"),
                                "nitro_type": NITRO.get(d.get("premium_type"))}})


# ---------- Telefon ----------
PTYPE = {PhoneNumberType.MOBILE: "Mobil", PhoneNumberType.FIXED_LINE: "Sabit hat",
         PhoneNumberType.FIXED_LINE_OR_MOBILE: "Sabit/Mobil", PhoneNumberType.TOLL_FREE: "Ücretsiz hat",
         PhoneNumberType.PREMIUM_RATE: "Ücretli hat", PhoneNumberType.VOIP: "VoIP",
         PhoneNumberType.PERSONAL_NUMBER: "Kişisel", PhoneNumberType.PAGER: "Çağrı cihazı",
         PhoneNumberType.UAN: "UAN", PhoneNumberType.VOICEMAIL: "Sesli mesaj",
         PhoneNumberType.SHARED_COST: "Paylaşımlı ücret"}


@app.route("/api/phoneinfo")
def api_phoneinfo():
    raw = request.args.get("phone", "").strip()
    if not raw:
        return bad("Telefon numarası gir.")
    try:
        num = phonenumbers.parse(raw, None if raw.startswith("+") else "TR")
    except phonenumbers.NumberParseException as e:
        return bad("Numara çözümlenemedi: " + str(e))
    F = phonenumbers.PhoneNumberFormat
    return jsonify({"valid": phonenumbers.is_valid_number(num),
                    "international": phonenumbers.format_number(num, F.INTERNATIONAL),
                    "e164": phonenumbers.format_number(num, F.E164),
                    "national": phonenumbers.format_number(num, F.NATIONAL),
                    "country_code": num.country_code, "region": phonenumbers.region_code_for_number(num),
                    "location": geocoder.description_for_number(num, "tr") or None,
                    "carrier": carrier.name_for_number(num, "tr") or None,
                    "type": PTYPE.get(phonenumbers.number_type(num), "Bilinmiyor"),
                    "timezones": list(pn_tz.time_zones_for_number(num))})


# ---------- RDAP / crt.sh / Wayback / Pwned Passwords ----------
def iso_days(s):
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).days
    except Exception:
        return None


@route("/api/rdap")
def api_rdap():
    d = request.args.get("domain", "").strip().lower()
    if not valid_domain(d):
        return bad("Geçersiz domain.")

    def run():
        r = get("https://rdap.org/domain/" + d, allow_redirects=True)
        if r.status_code == 404:
            return {"error": "RDAP kaydı bulunamadı."}
        r.raise_for_status()
        j = r.json()
        ev = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", [])}
        registrar = None
        for ent in j.get("entities", []):
            if "registrar" in ent.get("roles", []):
                try:
                    for item in ent["vcardArray"][1]:
                        if item[0] == "fn":
                            registrar = item[3]
                except Exception:
                    pass
        created = ev.get("registration")
        return {"domain": j.get("ldhName") or d, "registrar": registrar, "created": created,
                "expires": ev.get("expiration"), "updated": ev.get("last changed"),
                "age_days": iso_days(created) if created else None, "status": j.get("status", []),
                "nameservers": [n.get("ldhName") for n in j.get("nameservers", []) if n.get("ldhName")]}
    data = cached(("rdap", d), run)
    return bad(data["error"], 404) if "error" in data else jsonify(data)


@app.route("/api/subdomains")
def api_subdomains():
    d = request.args.get("domain", "").strip().lower()
    if not valid_domain(d):
        return bad("Geçersiz domain.")

    def run():
        r = get("https://crt.sh/", params={"q": "%." + d, "output": "json"}, timeout=30)
        r.raise_for_status()
        names = set()
        for row in r.json():
            for n in str(row.get("name_value", "")).split("\n"):
                n = n.strip().lower().lstrip("*.")
                if n and (n == d or n.endswith("." + d)):
                    names.add(n)
        lst = sorted(names)
        return {"domain": d, "count": len(lst), "subdomains": lst[:300]}
    try:
        return jsonify(cached(("sub", d), run))
    except (requests.RequestException, ValueError) as e:
        return bad("Kaynağa ulaşılamadı: " + e.__class__.__name__, 502)


@app.route("/api/wayback")
def api_wayback():
    d = request.args.get("domain", "").strip().lower()
    if not valid_domain(d):
        return bad("Geçersiz domain.")

    def snap(ts=None):
        params = {"url": d, **({"timestamp": ts} if ts else {})}
        c = (get("https://archive.org/wayback/available", params=params).json().get("archived_snapshots") or {}).get("closest")
        return {"timestamp": c.get("timestamp"), "url": c.get("url")} if c else None

    def run():
        first, last = snap("19900101"), snap()
        return {"domain": d, "available": bool(first or last), "first": first, "last": last}
    try:
        return jsonify(cached(("wb", d), run))
    except (requests.RequestException, ValueError) as e:
        return bad("Kaynağa ulaşılamadı: " + e.__class__.__name__, 502)


@route("/api/password")
def api_password():
    prefix = request.args.get("prefix", "").strip().upper()
    if not re.fullmatch(r"[0-9A-F]{5}", prefix):
        return bad("Geçersiz ön ek.")
    r = get("https://api.pwnedpasswords.com/range/" + prefix, headers={"Add-Padding": "true"})
    r.raise_for_status()
    resp = Response(r.text, mimetype="text/plain")
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------- Kullanıcı adı araması ----------
US = requests.Session()
BH = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
      "Accept-Language": "en-US,en;q=0.9", "Accept": "text/html,application/json;q=0.9,*/*;q=0.8"}
UT = 7
GH_TOKEN = os.environ.get("GITHUB_TOKEN")


def P(**kw):
    ex = [[str(k), str(v)] for k, v in kw.pop("extra", []) if k and v not in (None, "", [], {})]
    out = {k: v for k, v in kw.items() if v not in (None, "", [], {})}
    if ex:
        out["extra"] = ex
    return out


def ts(v, ms=False):
    try:
        return datetime.fromtimestamp(v / 1000 if ms else v, tz=timezone.utc).date().isoformat()
    except Exception:
        return None


def strip_html(s):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", s or "")).strip() or None


def og(t, prop):
    for pat in (rf'<meta[^>]+property=["\']{prop}["\'][^>]*content=["\']([^"\']*)',
                rf'<meta[^>]+content=["\']([^"\']*)["\'][^>]*property=["\']{prop}["\']'):
        m = re.search(pat, t, re.I)
        if m:
            return _html.unescape(m.group(1)).strip() or None
    return None


def site(id, name, cat, url, kind="status", **kw):
    return {"id": id, "name": name, "cat": cat, "url": url, "kind": kind, **kw}


def k_status(s, u):
    r = US.get(s.get("probe", s["url"]).format(u=u), headers={**BH, **s.get("headers", {})},
               timeout=UT, allow_redirects=True)
    if r.status_code in (404, 410):
        return {"status": "missing"}
    if r.status_code == 200:
        if u.lower() not in r.url.lower():
            return {"status": "missing"}
        if s.get("missing_text") and s["missing_text"].lower() in r.text.lower():
            return {"status": "missing"}
        if s.get("og"):
            return {"status": "found", "profile": P(name=og(r.text, "og:title"), bio=og(r.text, "og:description"),
                                                    avatar=og(r.text, "og:image"))}
        return {"status": "found"}
    return {"status": "unknown", "note": f"HTTP {r.status_code}"}


def k_json(s, u):
    r = US.get(s["probe"].format(u=u), headers={**BH, "Accept": "application/json", **s.get("headers", {})}, timeout=UT)
    if r.status_code in s.get("miss", (404,)):
        return {"status": "missing"}
    if r.status_code != 200:
        return {"status": "unknown", "note": f"HTTP {r.status_code}"}
    j = r.json()
    if not s["test"](j):
        return {"status": "missing"}
    return {"status": "found", "profile": s["parse"](j)}


def k_tg(s, u):
    r = US.get(f"https://t.me/{u}", headers=BH, timeout=UT)
    if r.status_code != 200:
        return {"status": "unknown", "note": f"HTTP {r.status_code}"}
    title = og(r.text, "og:title") or ""
    if not title or title.lower().startswith("telegram: contact"):
        return {"status": "missing"}
    return {"status": "found", "profile": P(name=title, bio=og(r.text, "og:description"), avatar=og(r.text, "og:image"))}


def k_steam(s, u):
    r = US.get(f"https://steamcommunity.com/id/{u}", params={"xml": 1}, headers=BH, timeout=UT)
    if r.status_code != 200:
        return {"status": "unknown", "note": f"HTTP {r.status_code}"}
    t = r.text
    if "<steamID64>" not in t:
        return {"status": "missing"}

    def g(tag):
        m = re.search(rf"<{tag}><!\[CDATA\[(.*?)\]\]></{tag}>", t, re.S)
        return m.group(1) if m else None
    return {"status": "found", "profile": P(name=g("steamID"), avatar=g("avatarFull"), location=g("location"),
                                            bio=strip_html(g("summary")), joined=g("memberSince"))}


def k_roblox(s, u):
    r = US.post("https://users.roblox.com/v1/usernames/users",
                json={"usernames": [u], "excludeBannedUsers": False}, headers=BH, timeout=UT)
    if r.status_code != 200:
        return {"status": "unknown", "note": f"HTTP {r.status_code}"}
    d = r.json().get("data") or []
    if not d:
        return {"status": "missing"}
    d, av = d[0], None
    try:
        av = US.get("https://thumbnails.roblox.com/v1/users/avatar-headshot",
                    params={"userIds": d["id"], "size": "150x150", "format": "Png"},
                    headers=BH, timeout=5).json()["data"][0]["imageUrl"]
    except Exception:
        pass
    return {"status": "found", "profile": P(name=d.get("displayName"), avatar=av, extra=[("ID", d["id"])],
                                            url=f"https://www.roblox.com/users/{d['id']}/profile")}


def k_twitch(s, u):
    q = ('query{user(login:"%s"){id displayName description createdAt profileImageURL(width:150) '
         'followers{totalCount}}}' % u)
    r = US.post("https://gql.twitch.tv/gql", json={"query": q}, timeout=UT,
                headers={**BH, "Client-ID": "kimne78kx3ncx6brgo4mv6wki5h1ko"})
    if r.status_code != 200:
        return {"status": "unknown", "note": f"HTTP {r.status_code}"}
    us = (r.json().get("data") or {}).get("user")
    if not us:
        return {"status": "missing"}
    return {"status": "found", "profile": P(name=us.get("displayName"), bio=us.get("description"),
                                            avatar=us.get("profileImageURL"),
                                            followers=(us.get("followers") or {}).get("totalCount"),
                                            joined=(us.get("createdAt") or "")[:10])}


KINDS = {"status": k_status, "json": k_json, "tg": k_tg, "steam": k_steam, "roblox": k_roblox, "twitch": k_twitch}


def p_gitlab(j):
    x = j[0]
    return P(name=x.get("name"), avatar=x.get("avatar_url"), url=x.get("web_url"))


def p_hn(j):
    return P(bio=strip_html(j.get("about")), joined=ts(j.get("created")), extra=[("Karma", j.get("karma"))],
             url="https://news.ycombinator.com/user?id=" + str(j.get("id")))


def p_keybase(j):
    t = j["them"][0]
    pr = t.get("profile") or {}
    proofs = (t.get("proofs_summary") or {}).get("all") or []
    return P(name=pr.get("full_name"), bio=pr.get("bio"), location=pr.get("location"),
             avatar=((t.get("pictures") or {}).get("primary") or {}).get("url"),
             extra=[(p.get("proof_type"), p.get("nametag")) for p in proofs])


def t_wiki(j):
    return "userid" in (((j.get("query") or {}).get("users") or [{}])[0])


def p_wiki(j):
    us = j["query"]["users"][0]
    return P(joined=(us.get("registration") or "")[:10], extra=[("Düzenleme", us.get("editcount"))],
             url="https://en.wikipedia.org/wiki/User:" + us.get("name", "").replace(" ", "_"))


def p_gravatar(j):
    e = j["entry"][0]
    return P(name=e.get("displayName"), bio=e.get("aboutMe"), avatar=e.get("thumbnailUrl"),
             location=e.get("currentLocation"),
             extra=[(a.get("shortname"), a.get("url")) for a in e.get("accounts", [])])


def p_reddit(j):
    d = j["data"]
    return P(name=d.get("name"), bio=(d.get("subreddit") or {}).get("public_description"),
             avatar=(d.get("icon_img") or "").split("?")[0], joined=ts(d.get("created_utc")),
             extra=[("Post karma", d.get("link_karma")), ("Yorum karma", d.get("comment_karma"))])


def p_lichess(j):
    p = j.get("profile") or {}
    nm = " ".join(x for x in (p.get("firstName"), p.get("lastName")) if x) or j.get("username")
    return P(name=nm, bio=p.get("bio"), location=p.get("location"), joined=ts(j.get("createdAt"), True),
             extra=[("Oyun", (j.get("count") or {}).get("all")), ("Kapalı hesap", "evet" if j.get("disabled") else None)],
             url=j.get("url"))


def p_speedrun(j):
    d = j["data"]
    return P(name=(d.get("names") or {}).get("international"), joined=(d.get("signup") or "")[:10],
             location=(((d.get("location") or {}).get("country") or {}).get("names") or {}).get("international"),
             extra=[(k.title(), (d.get(k) or {}).get("uri")) for k in ("twitch", "youtube", "twitter", "instagram")],
             url=d.get("weblink"))


SITES = [
    site("github", "GitHub", "Geliştirici", "https://github.com/{u}", "json",
         probe="https://api.github.com/users/{u}", rx=r"^[A-Za-z0-9-]{1,39}$",
         headers=({"Authorization": "Bearer " + GH_TOKEN} if GH_TOKEN else {}),
         test=lambda j: bool(j.get("login")),
         parse=lambda j: P(name=j.get("name"), bio=j.get("bio"), avatar=j.get("avatar_url"),
                           followers=j.get("followers"), location=j.get("location"),
                           joined=(j.get("created_at") or "")[:10],
                           extra=[("Şirket", j.get("company")), ("Web", j.get("blog")),
                                  ("X", j.get("twitter_username")), ("Repo", j.get("public_repos"))])),
    site("gitlab", "GitLab", "Geliştirici", "https://gitlab.com/{u}", "json",
         probe="https://gitlab.com/api/v4/users?username={u}",
         test=lambda j: isinstance(j, list) and len(j) > 0, parse=p_gitlab),
    site("codeberg", "Codeberg", "Geliştirici", "https://codeberg.org/{u}", "json",
         probe="https://codeberg.org/api/v1/users/{u}", test=lambda j: bool(j.get("login")),
         parse=lambda j: P(name=j.get("full_name"), bio=j.get("description"), avatar=j.get("avatar_url"),
                           followers=j.get("followers_count"), location=j.get("location"),
                           joined=(j.get("created") or "")[:10], extra=[("Web", j.get("website"))])),
    site("dockerhub", "Docker Hub", "Geliştirici", "https://hub.docker.com/u/{u}", "json",
         probe="https://hub.docker.com/v2/users/{u}/", test=lambda j: bool(j.get("username")),
         parse=lambda j: P(name=j.get("full_name"), location=j.get("location"), avatar=j.get("gravatar_url"),
                           joined=(j.get("date_joined") or "")[:10], extra=[("Şirket", j.get("company"))])),
    site("devto", "Dev.to", "Geliştirici", "https://dev.to/{u}", "json",
         probe="https://dev.to/api/users/by_username?url={u}", test=lambda j: bool(j.get("username")),
         parse=lambda j: P(name=j.get("name"), bio=j.get("summary"), avatar=j.get("profile_image"),
                           location=j.get("location"), joined=j.get("joined_at"),
                           extra=[("GitHub", j.get("github_username")), ("X", j.get("twitter_username")),
                                  ("Web", j.get("website_url"))])),
    site("hackernews", "Hacker News", "Geliştirici", "https://news.ycombinator.com/user?id={u}", "json",
         probe="https://hacker-news.firebaseio.com/v0/user/{u}.json", test=lambda j: bool(j), parse=p_hn),
    site("keybase", "Keybase", "Geliştirici", "https://keybase.io/{u}", "json",
         probe="https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}&fields=basics,profile,pictures,proofs_summary",
         test=lambda j: bool(j.get("them") and j["them"][0]), parse=p_keybase),
    site("wikipedia", "Wikipedia", "Forum / Blog", "https://en.wikipedia.org/wiki/User:{u}", "json",
         probe="https://en.wikipedia.org/w/api.php?action=query&list=users&ususers={u}&usprop=editcount%7Cregistration&format=json",
         test=t_wiki, parse=p_wiki),
    site("gravatar", "Gravatar", "Sosyal", "https://gravatar.com/{u}", "json",
         probe="https://en.gravatar.com/{u}.json", test=lambda j: bool(j.get("entry")), parse=p_gravatar),
    site("minecraft", "Minecraft", "Oyun", "https://namemc.com/profile/{u}", "json",
         probe="https://api.mojang.com/users/profiles/minecraft/{u}", rx=r"^\w{3,16}$", miss=(404, 204),
         test=lambda j: bool(j.get("id")),
         parse=lambda j: P(name=j.get("name"), avatar="https://mc-heads.net/avatar/%s/100" % j["id"],
                           extra=[("UUID", j["id"])], url="https://namemc.com/profile/" + str(j.get("name")))),
    site("roblox", "Roblox", "Oyun", "https://www.roblox.com/user.aspx?username={u}", "roblox", rx=r"^[A-Za-z0-9_]{3,20}$"),
    site("steam", "Steam", "Oyun", "https://steamcommunity.com/id/{u}", "steam", rx=r"^[A-Za-z0-9_-]{2,32}$"),
    site("twitch", "Twitch", "Oyun", "https://www.twitch.tv/{u}", "twitch", rx=r"^\w{4,25}$"),
    site("chess", "Chess.com", "Oyun", "https://www.chess.com/member/{u}", "json",
         probe="https://api.chess.com/pub/player/{u}", rx=r"^[A-Za-z0-9_-]{3,25}$",
         test=lambda j: bool(j.get("username")),
         parse=lambda j: P(name=j.get("name"), avatar=j.get("avatar"), followers=j.get("followers"),
                           location=j.get("location"), joined=ts(j.get("joined")),
                           extra=[("Ülke", (j.get("country") or "").rsplit("/", 1)[-1]), ("Durum", j.get("status"))],
                           url=j.get("url"))),
    site("lichess", "Lichess", "Oyun", "https://lichess.org/@/{u}", "json",
         probe="https://lichess.org/api/user/{u}", rx=r"^[A-Za-z0-9_-]{2,30}$",
         test=lambda j: bool(j.get("id")), parse=p_lichess),
    site("speedrun", "Speedrun.com", "Oyun", "https://www.speedrun.com/users/{u}", "json",
         probe="https://www.speedrun.com/api/v1/users/{u}", test=lambda j: bool(j.get("data")), parse=p_speedrun),
    site("itch", "Itch.io", "Oyun", "https://{u}.itch.io", rx=r"^[A-Za-z0-9_-]{2,40}$"),
    site("newgrounds", "Newgrounds", "Oyun", "https://{u}.newgrounds.com", rx=r"^[A-Za-z0-9_-]{2,40}$"),
    site("reddit", "Reddit", "Sosyal", "https://www.reddit.com/user/{u}", "json",
         probe="https://www.reddit.com/user/{u}/about.json", rx=r"^[\w-]{3,20}$",
         headers={"User-Agent": "NEXUS-OSINT/1.0"},
         test=lambda j: bool((j.get("data") or {}).get("name")), parse=p_reddit),
    site("mastodon", "Mastodon", "Sosyal", "https://mastodon.social/@{u}", "json",
         probe="https://mastodon.social/api/v1/accounts/lookup?acct={u}", test=lambda j: bool(j.get("id")),
         parse=lambda j: P(name=j.get("display_name"), bio=strip_html(j.get("note")), avatar=j.get("avatar"),
                           followers=j.get("followers_count"), joined=(j.get("created_at") or "")[:10],
                           url=j.get("url"))),
    site("bluesky", "Bluesky", "Sosyal", "https://bsky.app/profile/{u}.bsky.social", "json",
         probe="https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={u}.bsky.social",
         rx=r"^[A-Za-z0-9-]{3,63}$", miss=(400, 404), test=lambda j: bool(j.get("did")),
         parse=lambda j: P(name=j.get("displayName"), bio=j.get("description"), avatar=j.get("avatar"),
                           followers=j.get("followersCount"), joined=(j.get("createdAt") or "")[:10],
                           url="https://bsky.app/profile/" + str(j.get("handle")))),
    site("youtube", "YouTube", "Sosyal", "https://www.youtube.com/@{u}", headers={"Cookie": "CONSENT=YES+1; SOCS=CAI"}),
    site("tumblr", "Tumblr", "Sosyal", "https://{u}.tumblr.com", rx=r"^[A-Za-z0-9-]{1,40}$"),
    site("telegram", "Telegram", "Sosyal", "https://t.me/{u}", "tg", rx=r"^[A-Za-z0-9_]{5,32}$"),
]

for _i, _n, _c, _u in [
    ("pypi", "PyPI", "Geliştirici", "https://pypi.org/user/{u}/"),
    ("kaggle", "Kaggle", "Geliştirici", "https://www.kaggle.com/{u}"),
    ("sourceforge", "SourceForge", "Geliştirici", "https://sourceforge.net/u/{u}/"),
    ("pastebin", "Pastebin", "Forum / Blog", "https://pastebin.com/u/{u}"),
    ("medium", "Medium", "Forum / Blog", "https://medium.com/@{u}"),
    ("aboutme", "About.me", "Forum / Blog", "https://about.me/{u}"),
    ("pinterest", "Pinterest", "Sosyal", "https://www.pinterest.com/{u}/"),
    ("behance", "Behance", "Sosyal", "https://www.behance.net/{u}"),
    ("dribbble", "Dribbble", "Sosyal", "https://dribbble.com/{u}"),
    ("patreon", "Patreon", "Sosyal", "https://www.patreon.com/{u}"),
    ("linktree", "Linktree", "Sosyal", "https://linktr.ee/{u}"),
    ("kofi", "Ko-fi", "Sosyal", "https://ko-fi.com/{u}"),
    ("soundcloud", "SoundCloud", "Müzik / Medya", "https://soundcloud.com/{u}"),
    ("vimeo", "Vimeo", "Müzik / Medya", "https://vimeo.com/{u}"),
    ("lastfm", "Last.fm", "Müzik / Medya", "https://www.last.fm/user/{u}"),
    ("bandcamp", "Bandcamp", "Müzik / Medya", "https://bandcamp.com/{u}"),
    ("letterboxd", "Letterboxd", "Müzik / Medya", "https://letterboxd.com/{u}/"),
    ("flickr", "Flickr", "Müzik / Medya", "https://www.flickr.com/people/{u}/"),
]:
    SITES.append(site(_i, _n, _c, _u))

for _i, _n, _c, _u in [
    ("instagram", "Instagram", "Sosyal", "https://www.instagram.com/{u}/"),
    ("x", "X / Twitter", "Sosyal", "https://x.com/{u}"),
    ("tiktok", "TikTok", "Sosyal", "https://www.tiktok.com/@{u}"),
    ("facebook", "Facebook", "Sosyal", "https://www.facebook.com/{u}"),
    ("snapchat", "Snapchat", "Sosyal", "https://www.snapchat.com/add/{u}"),
    ("threads", "Threads", "Sosyal", "https://www.threads.net/@{u}"),
    ("linkedin", "LinkedIn", "Sosyal", "https://www.linkedin.com/in/{u}"),
    ("spotify", "Spotify", "Müzik / Medya", "https://open.spotify.com/user/{u}"),
    ("psn", "PSNProfiles", "Oyun", "https://psnprofiles.com/{u}"),
    ("xbox", "Xbox Gamertag", "Oyun", "https://xboxgamertag.com/search/{u}"),
]:
    SITES.append(site(_i, _n, _c, _u, "manual", manual=True))

for _s in SITES:
    if _s["id"] in ("youtube", "pinterest", "soundcloud", "linktree", "vimeo", "medium"):
        _s["og"] = True

SITE_MAP = {s["id"]: s for s in SITES}


def run_site(s, u):
    base = {"id": s["id"], "name": s["name"], "cat": s["cat"], "url": s["url"].format(u=u)}
    if s.get("manual"):
        return {**base, "status": "manual"}
    if not re.fullmatch(s.get("rx", r"^[A-Za-z0-9._-]{1,40}$"), u):
        return {**base, "status": "n/a"}
    try:
        res = KINDS[s["kind"]](s, u)
    except requests.RequestException:
        return {**base, "status": "unknown", "note": "Siteye ulaşılamadı"}
    except Exception:
        return {**base, "status": "unknown", "note": "Beklenmeyen yanıt"}
    prof = res.get("profile") or {}
    if prof.get("url"):
        base["url"] = prof.pop("url")
    return {**base, **res}


@app.route("/api/usersites")
def api_usersites():
    return jsonify([{"id": s["id"], "name": s["name"], "cat": s["cat"], "url": s["url"],
                     "manual": bool(s.get("manual"))} for s in SITES])


@app.route("/api/usercheck")
def api_usercheck():
    sid, u = request.args.get("site", ""), request.args.get("u", "").strip()
    s = SITE_MAP.get(sid)
    if not s:
        return bad("Bilinmeyen site.", 404)
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", u):
        return bad("Geçersiz kullanıcı adı.")
    key = ("uc", sid, u.lower())
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < TTL:
        return jsonify(hit[1])
    res = run_site(s, u)
    if res["status"] in ("found", "missing"):
        _cache[key] = (time.time(), res)
    return jsonify(res)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)