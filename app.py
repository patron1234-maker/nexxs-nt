import os
import re
import time
import hashlib
import ipaddress
import threading
from datetime import datetime, timezone

import requests
import phonenumbers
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

# ---------- Basit istek sınırı (IP başına dakikada 90) ----------
_hits = {}
_lock = threading.Lock()
LIMIT = 90


@app.before_request
def rate_limit():
    if not request.path.startswith("/api/"):
        return None
    ip = (request.headers.get("x-forwarded-for", "").split(",")[0].strip()
          or request.remote_addr or "?")
    now = time.time()
    with _lock:
        arr = [t for t in _hits.get(ip, []) if now - t < 60]
        if len(arr) >= LIMIT:
            _hits[ip] = arr
            return jsonify({"error": "Çok fazla istek, biraz bekle."}), 429
        arr.append(now)
        _hits[ip] = arr
        if len(_hits) > 2000:
            _hits.clear()
    return None


# ---------- Önbellek (10 dk, hatalar önbelleğe alınmaz) ----------
_cache = {}
TTL = 600


def cached(key, fn):
    now = time.time()
    hit = _cache.get(key)
    if hit and now - hit[0] < TTL:
        return hit[1]
    val = fn()
    if len(_cache) > 500:
        _cache.clear()
    _cache[key] = (now, val)
    return val


# ---------- Doğrulama ----------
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


def upstream_error(e):
    return bad("Kaynağa ulaşılamadı: " + e.__class__.__name__, 502)


# ---------- Sayfa ----------
@app.route("/")
def index():
    return render_template("index.html")


# ---------- Hudson Rock ----------
HR = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/"


def hudson(kind, param, value):
    def run():
        r = get(HR + "search-by-" + kind, params={param: value})
        r.raise_for_status()
        data = r.json()
        if isinstance(data, dict) and "total" not in data:
            st = data.get("stealers")
            if isinstance(st, list):
                data["total"] = len(st)
        return data

    return cached(("hr", kind, value.lower()), run)


@app.route("/api/email")
def api_email():
    v = request.args.get("email", "").strip().lower()
    if not EMAIL_RE.match(v):
        return bad("Geçersiz e-posta.")
    try:
        return jsonify(hudson("email", "email", v))
    except requests.RequestException as e:
        return upstream_error(e)


@app.route("/api/username")
def api_username():
    v = request.args.get("username", "").strip()
    if not (1 <= len(v) <= 64) or re.search(r"\s", v):
        return bad("Geçersiz kullanıcı adı.")
    try:
        return jsonify(hudson("username", "username", v))
    except requests.RequestException as e:
        return upstream_error(e)


@app.route("/api/domain")
def api_domain():
    v = request.args.get("domain", "").strip().lower()
    if not valid_domain(v):
        return bad("Geçersiz domain.")
    try:
        return jsonify(hudson("domain", "domain", v))
    except requests.RequestException as e:
        return upstream_error(e)


@app.route("/api/phone")
def api_phone():
    v = re.sub(r"[\s\-()]", "", request.args.get("phone", "")).strip()
    if not re.fullmatch(r"\+?\d{7,20}", v):
        return bad("Geçersiz telefon.")
    try:
        return jsonify(hudson("username", "username", v))
    except requests.RequestException as e:
        return upstream_error(e)


# ---------- XposedOrNot ----------
@app.route("/api/breach")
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

    try:
        return jsonify(cached(("xon", v), run))
    except requests.RequestException as e:
        return upstream_error(e)


# ---------- LeakCheck (genel API) ----------
@app.route("/api/leakcheck")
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

    try:
        return jsonify(cached(("lc", v), run))
    except requests.RequestException as e:
        return upstream_error(e)


# ---------- Gravatar ----------
@app.route("/api/gravatar")
def api_gravatar():
    v = request.args.get("email", "").strip().lower()
    if not EMAIL_RE.match(v):
        return bad("Geçersiz e-posta.")
    h = hashlib.md5(v.encode()).hexdigest()
    return jsonify({"hash": h, "url": f"https://www.gravatar.com/avatar/{h}?d=404"})


# ---------- DNS ----------
def dns_query(name, rtype):
    r = get("https://dns.google/resolve", params={"name": name, "type": rtype})
    r.raise_for_status()
    return r.json()


@app.route("/api/dns")
def api_dns():
    d = request.args.get("domain", "").strip().lower()
    if not valid_domain(d):
        return bad("Geçersiz domain.")
    try:
        return jsonify(cached(("dns", d), lambda: dns_query(d, "A")))
    except requests.RequestException as e:
        return upstream_error(e)


@app.route("/api/mailrecords")
def api_mailrecords():
    d = request.args.get("domain", "").strip().lower()
    if not valid_domain(d):
        return bad("Geçersiz domain.")

    def txt_values(name):
        j = dns_query(name, "TXT")
        return [a.get("data", "").replace('" "', "").strip('"') for a in j.get("Answer", []) if a.get("type") == 16]

    def run():
        mx_j = dns_query(d, "MX")
        mx = [a.get("data", "") for a in mx_j.get("Answer", []) if a.get("type") == 15]
        spf = next((t for t in txt_values(d) if t.lower().startswith("v=spf1")), None)
        dmarc = next((t for t in txt_values("_dmarc." + d) if t.upper().startswith("V=DMARC1")), None)
        return {"domain": d, "mx": mx, "spf": spf, "dmarc": dmarc}

    try:
        return jsonify(cached(("mail", d), run))
    except requests.RequestException as e:
        return upstream_error(e)


# ---------- IP (yedekli) ----------
def ip_ipwho(v):
    r = get("https://ipwho.is/" + v)
    r.raise_for_status()
    j = r.json()
    if not j.get("success", True):
        raise ValueError(j.get("message", "ipwho.is hata verdi"))
    conn = j.get("connection") or {}
    tz = j.get("timezone") or {}
    return {
        "ip": j.get("ip"), "city": j.get("city"), "region": j.get("region"),
        "country": j.get("country"), "country_name": j.get("country"),
        "country_code": j.get("country_code"), "postal": j.get("postal"),
        "latitude": j.get("latitude"), "longitude": j.get("longitude"),
        "timezone": tz.get("id"), "asn": conn.get("asn"),
        "org": conn.get("org") or conn.get("isp"), "hostname": conn.get("domain"),
    }


def ip_ipapi(v):
    r = get("http://ip-api.com/json/" + v, params={
        "fields": "status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,reverse,query"})
    r.raise_for_status()
    j = r.json()
    if j.get("status") != "success":
        raise ValueError(j.get("message", "ip-api hata verdi"))
    return {
        "ip": j.get("query"), "city": j.get("city"), "region": j.get("regionName"),
        "country": j.get("country"), "country_name": j.get("country"),
        "country_code": j.get("countryCode"), "postal": j.get("zip"),
        "latitude": j.get("lat"), "longitude": j.get("lon"),
        "timezone": j.get("timezone"), "asn": j.get("as"),
        "org": j.get("org") or j.get("isp"), "hostname": j.get("reverse") or None,
    }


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
    out = {
        "id": uid,
        "created_at": created.isoformat(),
        "age_days": days,
        "age_years": round(days / 365.25, 1),
        "profile": {},
    }

    def fetch_profile():
        r = get(f"https://japi.rest/discord/v1/user/{uid}")
        r.raise_for_status()
        return (r.json() or {}).get("data") or {}

    try:
        d = cached(("dc", uid), fetch_profile)
    except Exception:
        d = {}

    def cdn(kind, h):
        if not h:
            return None
        if str(h).startswith("http"):
            return h
        return f"https://cdn.discordapp.com/{kind}/{uid}/{h}.png?size=256"

    badges = d.get("public_flags_array") or d.get("badges") or []
    badges = [str(b if not isinstance(b, dict) else b.get("name", b)) for b in badges][:30]
    out["profile"] = {
        "username": d.get("username"),
        "global_name": d.get("global_name"),
        "discriminator": d.get("discriminator"),
        "avatar_url": d.get("avatarURL") or d.get("avatar_url") or cdn("avatars", d.get("avatar")),
        "banner_url": d.get("bannerURL") or d.get("banner_url") or cdn("banners", d.get("banner")),
        "bot": bool(d.get("bot")),
        "badges": badges,
        "accent_color": d.get("accent_color"),
        "nitro_type": NITRO.get(d.get("premium_type")),
    }
    return jsonify(out)


# ---------- Telefon ----------
PTYPE = {
    PhoneNumberType.MOBILE: "Mobil",
    PhoneNumberType.FIXED_LINE: "Sabit hat",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Sabit/Mobil",
    PhoneNumberType.TOLL_FREE: "Ücretsiz hat",
    PhoneNumberType.PREMIUM_RATE: "Ücretli hat",
    PhoneNumberType.VOIP: "VoIP",
    PhoneNumberType.PERSONAL_NUMBER: "Kişisel",
    PhoneNumberType.PAGER: "Çağrı cihazı",
    PhoneNumberType.UAN: "UAN",
    PhoneNumberType.VOICEMAIL: "Sesli mesaj",
    PhoneNumberType.SHARED_COST: "Paylaşımlı ücret",
}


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
    return jsonify({
        "valid": phonenumbers.is_valid_number(num),
        "international": phonenumbers.format_number(num, F.INTERNATIONAL),
        "e164": phonenumbers.format_number(num, F.E164),
        "national": phonenumbers.format_number(num, F.NATIONAL),
        "country_code": num.country_code,
        "region": phonenumbers.region_code_for_number(num),
        "location": geocoder.description_for_number(num, "tr") or None,
        "carrier": carrier.name_for_number(num, "tr") or None,
        "type": PTYPE.get(phonenumbers.number_type(num), "Bilinmiyor"),
        "timezones": list(pn_tz.time_zones_for_number(num)),
    })


# ---------- RDAP / WHOIS ----------
def iso_days(s):
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).days
    except Exception:
        return None


@app.route("/api/rdap")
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
        return {
            "domain": j.get("ldhName") or d,
            "registrar": registrar,
            "created": created,
            "expires": ev.get("expiration"),
            "updated": ev.get("last changed"),
            "age_days": iso_days(created) if created else None,
            "status": j.get("status", []),
            "nameservers": [n.get("ldhName") for n in j.get("nameservers", []) if n.get("ldhName")],
        }

    try:
        data = cached(("rdap", d), run)
        if "error" in data:
            return bad(data["error"], 404)
        return jsonify(data)
    except requests.RequestException as e:
        return upstream_error(e)


# ---------- Alt alan adları (crt.sh) ----------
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
        return upstream_error(e)


# ---------- Wayback ----------
@app.route("/api/wayback")
def api_wayback():
    d = request.args.get("domain", "").strip().lower()
    if not valid_domain(d):
        return bad("Geçersiz domain.")

    def snap(ts=None):
        params = {"url": d}
        if ts:
            params["timestamp"] = ts
        j = get("https://archive.org/wayback/available", params=params).json()
        c = (j.get("archived_snapshots") or {}).get("closest")
        return {"timestamp": c.get("timestamp"), "url": c.get("url")} if c else None

    def run():
        first = snap("19900101")
        last = snap()
        return {"domain": d, "available": bool(first or last), "first": first, "last": last}

    try:
        return jsonify(cached(("wb", d), run))
    except (requests.RequestException, ValueError) as e:
        return upstream_error(e)


# ---------- Pwned Passwords (k-anonymity) ----------
@app.route("/api/password")
def api_password():
    prefix = request.args.get("prefix", "").strip().upper()
    if not re.fullmatch(r"[0-9A-F]{5}", prefix):
        return bad("Geçersiz ön ek.")
    try:
        r = get("https://api.pwnedpasswords.com/range/" + prefix, headers={"Add-Padding": "true"})
        r.raise_for_status()
        resp = Response(r.text, mimetype="text/plain")
        resp.headers["Cache-Control"] = "no-store"
        return resp
    except requests.RequestException as e:
        return upstream_error(e)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)