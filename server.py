import os, csv, io, secrets, smtplib, re, base64, hashlib, unicodedata, json, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps

import psycopg
from psycopg.rows import dict_row
from flask import Flask, request, jsonify, session, send_file
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__, static_folder="static", static_url_path="")
app.secret_key = os.environ.get("SECRET_KEY", "CHANGE-ME-BEFORE-PRODUCTION")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "true").lower() == "true",
)

DATABASE_URL = os.environ.get("DATABASE_URL", "")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

PROVISIONAL = os.environ.get("PROVISIONAL_PASSWORD", "1234567890")   # code provisoire commun à tous les agents
MIN_PWD = 8                                                         # longueur minimale du code choisi par l'agent
TODAY = "(NOW() AT TIME ZONE 'Europe/Paris')::date"                 # "aujourd'hui" à l'heure de Paris
STATUSES = ("fait", "non_fait", "anomalie")
CONS_KEYS = ("gel", "essuie", "papier")
CONS_LABELS = {"gel": "Gel hydroalcoolique", "essuie": "Essuie-mains", "papier": "Papier toilette"}
CONS_VALUES = ("change", "plein", "inexistant", "autre")

# Les codes sont conservés chiffrés (pas en clair) pour que l'administrateur puisse les consulter.
try:
    from cryptography.fernet import Fernet
    _fernet = Fernet(base64.urlsafe_b64encode(hashlib.sha256((os.environ.get("CODES_KEY") or app.secret_key).encode()).digest()))
except ImportError:
    _fernet = None
    app.logger.warning("Module 'cryptography' absent : la consultation des codes par l'administrateur est désactivée (pip install cryptography).")

def enc(p):
    return _fernet.encrypt(p.encode()).decode() if _fernet else None

def dec(t):
    if not t or not _fernet: return None
    try: return _fernet.decrypt(t.encode()).decode()
    except Exception: return None

def norm(s):
    """Majuscules sans accents, pour comparer des libellés."""
    return "".join(c for c in unicodedata.normalize("NFD", str(s or "")) if unicodedata.category(c) != "Mn").strip().upper()

def consumables_for(room_type):
    """Consommables selon les désignations exactes des familles GHNE."""
    import unicodedata

    t = unicodedata.normalize(
        "NFKD", str(room_type or "")
    ).encode("ascii", "ignore").decode("ascii").upper()
    t = " ".join(t.split())

    gel_seul = {
        "CIRCULATIONS Z1",
    }

    gel_essuie = {
        "DETENTE Z2",
        "RESTAURATION Z2",
        "OFFICES ALIMENTAIRES Z2",
        "CHAMBRES Z1 SANS SANITAIRE",
        "CHAMBRES Z1 SANS SANITAIRES",
        "CHAMBRES Z2 SANS SANITAIRE",
        "CHAMBRES Z2 SANS SANITAIRES",
        "CHAMBRES Z3 SANS SANITAIRE",
        "CHAMBRES Z3 SANS SANITAIRES",
        "CHAMBRES Z4 SANS SANITAIRE",
        "CHAMBRES Z4 SANS SANITAIRES",
        "LABORATOIRES Z2",
        "LOCAUX DE SOINS Z1",
        "LOCAUX DE SOINS Z2",
        "LOCAUX DE SOINS Z3",
        "LOCAUX DE SOINS Z4",
        "VESTAIRES Z2",
        "VESTIAIRES Z2",
    }

    gel_essuie_papier = {
        "CHAMBRES Z1 AVEC SANITAIRE",
        "CHAMBRES Z1 AVEC SANITAIRES",
        "CHAMBRES Z2 AVEC SANITAIRE",
        "CHAMBRES Z2 AVEC SANITAIRES",
        "CHAMBRES Z3 AVEC SANITAIRE",
        "CHAMBRES Z3 AVEC SANITAIRES",
        "CHAMBRES Z4 AVEC SANITAIRE",
        "CHAMBRES Z4 AVEC SANITAIRES",
        "SANITAIRES Z2",
        "SANITAIRES Z2 PAR PASSAGE SUPPLEMENTAIRE",
    }

    if t in gel_seul:
        return ["gel"]

    if t in gel_essuie:
        return ["gel", "essuie"]

    if t in gel_essuie_papier:
        return ["gel", "essuie", "papier"]

    return []

def set_password(conn, uid, password, must_change=False):
    conn.execute("UPDATE users SET password_hash=%s,password_enc=%s,must_change=%s WHERE id=%s",
                 (generate_password_hash(password), enc(password), must_change, uid))

def next_matricule(conn):
    conn.execute("SELECT pg_advisory_xact_lock(7001)")
    n = conn.execute("SELECT COALESCE(MAX(SUBSTRING(matricule FROM 2)::int),0)+1 n FROM users WHERE matricule ~ '^A[0-9]+$'").fetchone()["n"]
    return f"A{n:03d}"

def csv_response(fields, rows, filename):
    out = io.StringIO()
    w = csv.DictWriter(out, fieldnames=fields, delimiter=";", extrasaction="ignore")
    w.writeheader(); w.writerows(rows)
    raw = io.BytesIO(("\ufeff" + out.getvalue()).encode("utf-8"))
    return send_file(raw, mimetype="text/csv", as_attachment=True, download_name=filename)

def traduire_francais(texte):
    texte = (texte or "").strip()
    if not texte:
        return ""

    cle = os.environ.get("DEEPL_AUTH_KEY")
    if not cle:
        raise ValueError("Clé API DeepL manquante dans Render.")

    donnees = urllib.parse.urlencode({
        "text": texte,
        "target_lang": "FR"
    }).encode("utf-8")

    url = "https://api-free.deepl.com/v2/translate"

    try:
        req = urllib.request.Request(
            url,
            data=donnees,
            headers={
                "Authorization": "DeepL-Auth-Key " + cle,
                "Content-Type": "application/x-www-form-urlencoded"
            },
            method="POST"
        )

        with urllib.request.urlopen(req, timeout=20) as response:
            resultat = json.loads(response.read().decode("utf-8"))

        traduction = resultat["translations"][0]["text"]
        return traduction.strip()

    except Exception as e:
        print("ERREUR DEEPL :", repr(e), flush=True)
        raise ValueError("Échec de la traduction automatique.")
def traduire_textes(textes, target_lang="FR"):
    textes = [str(t or "").strip() for t in textes]
    if not textes:
        return []
    if not any(textes):
        return [""] * len(textes)

    cle = os.environ.get("DEEPL_AUTH_KEY")
    if not cle:
        raise ValueError("Clé API DeepL manquante dans Render.")

    params = [("text", t) for t in textes]
    params.append(("target_lang", target_lang.upper()))
    donnees = urllib.parse.urlencode(params).encode("utf-8")
    url = "https://api-free.deepl.com/v2/translate"

    try:
        req = urllib.request.Request(
            url,
            data=donnees,
            headers={
                "Authorization": "DeepL-Auth-Key " + cle,
                "Content-Type": "application/x-www-form-urlencoded"
            },
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=30) as response:
            resultat = json.loads(response.read().decode("utf-8"))

        traductions = [
            x.get("text", "")
            for x in resultat.get("translations", [])
        ]

        if len(traductions) != len(textes):
            raise ValueError("Réponse de traduction incomplète.")

        return traductions

    except Exception as e:
        print("ERREUR DEEPL :", repr(e), flush=True)
        raise ValueError("Échec de la traduction automatique.") from e
@app.get("/api/deepl-languages")
def deepl_languages():
    cle = os.environ.get("DEEPL_AUTH_KEY")

    if not cle:
        return jsonify(error="Clé DeepL manquante."), 503

    url = "https://api-free.deepl.com/v3/languages?resource=translate_text"

    try:
        req = urllib.request.Request(
            url,
            headers={"Authorization": "DeepL-Auth-Key " + cle},
            method="GET"
        )

        with urllib.request.urlopen(req, timeout=20) as response:
            langues = json.loads(response.read().decode("utf-8"))

        disponibles = [
            {"code": x["lang"], "name": x["name"]}
            for x in langues
            if x.get("usable_as_target")
        ]

        return jsonify(languages=disponibles)

    except Exception as e:
        print("ERREUR LANGUES DEEPL :", repr(e), flush=True)
        return jsonify(error="Impossible de récupérer les langues DeepL."), 503
def db():
    if not DATABASE_URL:
        raise RuntimeError("La variable DATABASE_URL n'est pas configurée.")
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)

def init_db():
    schema = """
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL,
      email TEXT UNIQUE, password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin','agent')),
      active BOOLEAN NOT NULL DEFAULT TRUE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS sites (
      id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL UNIQUE, active BOOLEAN NOT NULL DEFAULT TRUE
    );
    CREATE TABLE IF NOT EXISTS areas (
      id BIGSERIAL PRIMARY KEY, site_id BIGINT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
      name TEXT NOT NULL, active BOOLEAN NOT NULL DEFAULT TRUE, UNIQUE(site_id,name)
    );
    CREATE TABLE IF NOT EXISTS rooms (
      id BIGSERIAL PRIMARY KEY, site_id BIGINT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
      area_id BIGINT REFERENCES areas(id) ON DELETE SET NULL,
      code TEXT NOT NULL, name TEXT NOT NULL, room_type TEXT NOT NULL DEFAULT 'Chambre',
      active BOOLEAN NOT NULL DEFAULT TRUE, UNIQUE(site_id,code)
    );
    CREATE TABLE IF NOT EXISTS assignments (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      room_id BIGINT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
      active BOOLEAN NOT NULL DEFAULT TRUE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(user_id,room_id)
    );
    CREATE TABLE IF NOT EXISTS work_logs (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id),
      room_id BIGINT NOT NULL REFERENCES rooms(id), work_date DATE NOT NULL DEFAULT CURRENT_DATE,
      status TEXT NOT NULL CHECK(status IN ('fait','non_fait','anomalie')),
      comment TEXT DEFAULT '', updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS password_resets (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, used BOOLEAN NOT NULL DEFAULT FALSE
    );
    """
    with db() as conn:
        conn.execute(schema)
        for stmt in (
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS matricule TEXT",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS nom TEXT",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS prenom TEXT",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS telephone TEXT",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS password_enc TEXT",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change BOOLEAN NOT NULL DEFAULT FALSE",
            "CREATE UNIQUE INDEX IF NOT EXISTS users_matricule_unique ON users(matricule) WHERE matricule IS NOT NULL",
            # locaux : bâtiment + étage, et unicité du code par (site, bâtiment, étage)
            "ALTER TABLE rooms ADD COLUMN IF NOT EXISTS building TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE rooms ADD COLUMN IF NOT EXISTS floor TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE rooms DROP CONSTRAINT IF EXISTS rooms_site_id_code_key",
            "CREATE UNIQUE INDEX IF NOT EXISTS rooms_loc_code_unique ON rooms(site_id,building,floor,code)",
            # historique : détail des consommables + copie du lieu (l'historique survit à la suppression d'un local)
            "ALTER TABLE work_logs ALTER COLUMN room_id DROP NOT NULL",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS site_name TEXT",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS building TEXT",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS floor TEXT",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS area_name TEXT",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS room_type TEXT",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS room_code TEXT",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS gel TEXT",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS essuie TEXT",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS papier TEXT",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS gel_note TEXT",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS essuie_note TEXT",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS papier_note TEXT",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS photo BYTEA",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS photo_mime TEXT",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS performed BOOLEAN",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS has_anomaly BOOLEAN",
            "ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS anomaly_comment TEXT",
            "CREATE INDEX IF NOT EXISTS work_logs_date_idx ON work_logs(work_date)",
        ):
            conn.execute(stmt)
        fk = conn.execute("SELECT confdeltype FROM pg_constraint WHERE conname='work_logs_room_id_fkey'").fetchone()
        if not fk or fk["confdeltype"] != "n":
            conn.execute("ALTER TABLE work_logs DROP CONSTRAINT IF EXISTS work_logs_room_id_fkey")
            conn.execute("ALTER TABLE work_logs ADD CONSTRAINT work_logs_room_id_fkey FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE SET NULL")
        # figer le lieu des anciennes interventions
        conn.execute("""UPDATE work_logs w SET site_name=s.name,building=r.building,floor=r.floor,area_name=a.name,room_type=r.room_type,room_code=r.code
          FROM rooms r JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id
          WHERE w.room_id=r.id AND w.site_name IS NULL""")
        admin_name = os.environ.get("ADMIN_USERNAME", "admin")
        admin_pass = os.environ.get("ADMIN_PASSWORD", "")
        admin_email = os.environ.get("ADMIN_EMAIL", "")
        if admin_pass:
            conn.execute("""
              INSERT INTO users(username,email,password_hash,role)
              VALUES (%s,%s,%s,'admin')
              ON CONFLICT(username) DO NOTHING
            """, (admin_name, admin_email or None, generate_password_hash(admin_pass)))

def current_user():
    uid = session.get("uid")
    if not uid: return None
    with db() as conn:
        return conn.execute("SELECT id,username,email,role,active,matricule,nom,prenom,telephone,must_change FROM users WHERE id=%s", (uid,)).fetchone()

def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        u = current_user()
        if not u or not u["active"]:
            return jsonify(error="Connexion requise."), 401
        return fn(*args, **kwargs)
    return wrapped

def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        u = current_user()
        if not u or not u["active"]:
            return jsonify(error="Connexion requise."), 401
        if u["role"] != "admin":
            return jsonify(error="Accès réservé à l'administrateur."), 403
        return fn(*args, **kwargs)
    return wrapped

def send_reset_email(to_email, link):
    host = os.environ.get("SMTP_HOST")
    if not host:
        raise RuntimeError("L'envoi d'e-mail n'est pas configuré.")
    msg = EmailMessage()
    msg["Subject"] = "Réinitialisation de votre mot de passe"
    msg["From"] = os.environ.get("SMTP_FROM", os.environ.get("SMTP_USER", ""))
    msg["To"] = to_email
    msg.set_content(f"Pour choisir un nouveau mot de passe, ouvrez ce lien (valable 30 minutes) :\n{link}\n")
    with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", "587"))) as s:
        s.starttls()
        user, password = os.environ.get("SMTP_USER"), os.environ.get("SMTP_PASSWORD")
        if user: s.login(user, password or "")
        s.send_message(msg)

@app.post("/api/translate-ui")
def translate_ui():
    d = request.get_json(force=True) or {}
    target = str(d.get("target") or "FR").upper()
    allowed = {"FR", "EN", "ES", "PT", "DE", "IT", "NL", "PL", "RO", "AR", "AF", "HA", "IG", "LN", "MG", "OM", "ST", "SW", "TN", "TS", "WO", "XH", "ZU"}
    texts = d.get("texts") or []

    if target not in allowed:
        return jsonify(error="Langue non prise en charge."), 400

    if not isinstance(texts, list) or len(texts) > 40:
        return jsonify(error="Lot de traduction invalide (40 textes maximum)."), 400

    if any(not isinstance(x, str) or len(x) > 5000 for x in texts):
        return jsonify(error="Texte de traduction invalide."), 400

    try:
        return jsonify(translations=traduire_textes(texts, target))
    except ValueError as e:
        return jsonify(error=str(e)), 503
@app.get("/")
def index():
    return app.send_static_file("index.html")

# ---------------------------------------------------------------- Authentification
@app.get("/api/me")
def me():
    u = current_user()
    if not u: return jsonify(user=None)
    return jsonify(user=u)

@app.post("/api/login")
def login():
    data = request.get_json(force=True)
    username, password = (data.get("username") or "").strip(), data.get("password") or ""
    with db() as conn:
        u = conn.execute("SELECT * FROM users WHERE username=%s AND active=TRUE", (username,)).fetchone()
    if not u or not check_password_hash(u["password_hash"], password):
        return jsonify(error="Identifiant ou mot de passe incorrect."), 401
    session.clear()
    session["uid"] = u["id"]
    return jsonify(ok=True, user={"id":u["id"],"username":u["username"],"role":u["role"],"must_change":u["must_change"]})

@app.post("/api/logout")
@login_required
def logout():
    session.clear()
    return jsonify(ok=True)

@app.post("/api/me/password")
@login_required
def change_my_password():
    u = current_user(); d = request.get_json(force=True)
    cur, new = d.get("current") or "", d.get("new") or ""
    with db() as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE id=%s", (u["id"],)).fetchone()
        if not check_password_hash(row["password_hash"], cur):
            return jsonify(error="Le code actuel est incorrect."), 400
        if len(new) < MIN_PWD:
            return jsonify(error=f"Le nouveau code doit contenir au moins {MIN_PWD} caractères."), 400
        if new == PROVISIONAL:
            return jsonify(error="Choisissez un code différent du code provisoire."), 400
        set_password(conn, u["id"], new, False)
    return jsonify(ok=True)

@app.post("/api/forgot")
def forgot():
    d = request.get_json(force=True)
    ident = (d.get("email") or d.get("identifier") or "").strip()
    # Réponse identique que le compte existe ou non. L'agent peut saisir son e-mail ou son matricule.
    if ident:
        with db() as conn:
            u = conn.execute("SELECT id,email FROM users WHERE (lower(email)=lower(%s) OR matricule=%s OR username=%s) AND active=TRUE",
                             (ident, ident, ident)).fetchone()
            if u and u["email"]:
                token = secrets.token_urlsafe(32)
                conn.execute("INSERT INTO password_resets(user_id,token_hash,expires_at) VALUES(%s,%s,%s)",
                             (u["id"], generate_password_hash(token), datetime.now(timezone.utc)+timedelta(minutes=30)))
                base_url = os.environ.get("APP_BASE_URL", request.host_url.rstrip("/"))
                link = f"{base_url}/?reset={token}"
                try: send_reset_email(u["email"], link)
                except Exception:
                    app.logger.exception("Échec de l'envoi du mail de réinitialisation")
    return jsonify(message="Si ce compte existe et possède une adresse e-mail, un message de réinitialisation vient d'être envoyé.")

@app.post("/api/reset")
def reset_password():
    data = request.get_json(force=True)
    token, password = data.get("token",""), data.get("password","")
    if len(password) < MIN_PWD:
        return jsonify(error=f"Le code doit contenir au moins {MIN_PWD} caractères."), 400
    if password == PROVISIONAL:
        return jsonify(error="Choisissez un code différent du code provisoire."), 400
    with db() as conn:
        rows = conn.execute("""
          SELECT pr.*,u.id AS uid FROM password_resets pr JOIN users u ON u.id=pr.user_id
          WHERE pr.used=FALSE AND pr.expires_at>NOW() ORDER BY pr.id DESC
        """).fetchall()
        match = next((r for r in rows if check_password_hash(r["token_hash"], token)), None)
        if not match: return jsonify(error="Lien invalide ou expiré."), 400
        set_password(conn, match["uid"], password, False)
        conn.execute("UPDATE password_resets SET used=TRUE WHERE id=%s", (match["id"],))
    return jsonify(ok=True)

# ---------------------------------------------------------------- Vue d'ensemble / interventions



def cloturer_locaux_sans_action():
    # HORAIRES DISPONIBLES :
    # 8 H :
    heure_limite = 6

    # 15 H 30 (version de réserve) :
    # heure_limite = 15.5

    with db() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(7002)")

        conn.execute(f"""
            INSERT INTO work_logs (
                user_id, room_id, work_date, status, comment,
                site_name, building, floor, area_name, room_type, room_code,
                performed, has_anomaly, anomaly_comment
            )
            SELECT
                x.user_id,
                r.id,
                ({TODAY} - 1),
                'non_fait',
                'Aucune action enregistrée la veille',
                s.name,
                r.building,
                r.floor,
                a.name,
                r.room_type,
                r.code,
                FALSE,
                FALSE,
                ''
            FROM assignments x
            JOIN users u ON u.id = x.user_id
            JOIN rooms r ON r.id = x.room_id
            JOIN sites s ON s.id = r.site_id
            LEFT JOIN areas a ON a.id = r.area_id
            WHERE x.active = TRUE
              AND u.active = TRUE
              AND u.role = 'agent'
              AND r.active = TRUE
              AND (
                  EXTRACT(HOUR FROM NOW() AT TIME ZONE 'Europe/Paris')
                  + EXTRACT(MINUTE FROM NOW() AT TIME ZONE 'Europe/Paris') / 60.0
              ) >= {heure_limite}
              AND NOT EXISTS (
                  SELECT 1
                  FROM work_logs w
                  WHERE w.user_id = x.user_id
                    AND w.room_id = r.id
                    AND w.work_date = ({TODAY} - 1)
              )
        """)

    
def latest_today_sql():
    """Dernière saisie du jour pour chaque (agent, local)."""
    return f"""(SELECT DISTINCT ON (w.user_id,COALESCE(w.room_id,-w.id)) w.status,COALESCE(w.room_type,r.room_type,'') rtype
        FROM work_logs w LEFT JOIN rooms r ON r.id=w.room_id WHERE w.work_date={TODAY}
        ORDER BY w.user_id,COALESCE(w.room_id,-w.id),w.updated_at DESC) l"""

@app.get("/api/overview")
@login_required
def overview():
    cloturer_locaux_sans_action()
    u = current_user()
    with db() as conn:
        if u["role"] == "admin":
            rooms = conn.execute("SELECT COUNT(*) n FROM rooms WHERE active=TRUE").fetchone()["n"]
            agents = conn.execute("SELECT COUNT(*) n FROM users WHERE role='agent' AND active=TRUE").fetchone()["n"]
            logs = conn.execute(f"SELECT status,COUNT(*) n FROM {latest_today_sql()} GROUP BY status").fetchall()
            ch = conn.execute(f"SELECT status,COUNT(*) n FROM {latest_today_sql()} WHERE upper(rtype) LIKE %s GROUP BY status", ("%CHAMBRE%",)).fetchall()
            return jsonify(role="admin", rooms=rooms, agents=agents, today=logs, chambres=ch)
        rows = conn.execute(f"""
        SELECT r.id,r.code,r.name,r.room_type,r.building,r.floor,s.name site,a.name area,
            l.id log_id,
            l.status,l.performed,l.has_anomaly,
            l.comment,l.anomaly_comment,
            l.gel,l.essuie,l.papier,l.gel_note,l.essuie_note,l.papier_note,
            to_char(l.updated_at AT TIME ZONE 'Europe/Paris','HH24:MI') done_at
          FROM assignments x JOIN rooms r ON r.id=x.room_id JOIN sites s ON s.id=r.site_id
          LEFT JOIN areas a ON a.id=r.area_id
          LEFT JOIN LATERAL (SELECT * FROM work_logs w WHERE w.room_id=r.id AND w.user_id=%s AND w.work_date={TODAY}
                             ORDER BY w.updated_at DESC LIMIT 1) l ON TRUE
          WHERE x.user_id=%s AND x.active=TRUE AND r.active=TRUE
          ORDER BY s.name,r.building,r.floor,a.name,r.code
        """, (u["id"],u["id"])).fetchall()
        for r in rows: r["consumables"] = consumables_for(r["room_type"])
        return jsonify(role="agent", rooms=rows)


@app.post("/api/work")
@app.post("/api/work/<int:work_id>")
@login_required
def save_work(work_id=None):
    u = current_user()

    if request.is_json:
        data = request.get_json(force=True)
        photo = None
    else:
        data = request.form
        photo = request.files.get("photo")

    try:
        room_id = int(data.get("room_id"))
    except (TypeError, ValueError):
        return jsonify(error="Local invalide."), 400

    def parse_bool(value):
        if isinstance(value, bool):
            return value
        if value is None:
            return None
        value = str(value).strip().lower()
        if value in ("true", "1", "oui", "yes"):
            return True
        if value in ("false", "0", "non", "no"):
            return False
        return None

    # Nouveaux choix indépendants
    if "performed" in data and "has_anomaly" in data:
        performed = parse_bool(data.get("performed"))
        has_anomaly = parse_bool(data.get("has_anomaly"))

        if performed is None or has_anomaly is None:
            return jsonify(error="Indiquez si la prestation est réalisée et s'il y a une anomalie."), 400

    # Compatibilité avec l'ancien formulaire
    else:
        old_status = data.get("status")

        if old_status not in STATUSES:
            return jsonify(error="Statut invalide."), 400

        performed = {
            "fait": True,
            "non_fait": False,
            "anomalie": None
        }[old_status]

        has_anomaly = old_status == "anomalie"

    # Le champ status reste renseigné pour les anciens écrans
    if has_anomaly:
        status = "anomalie"
    elif performed:
        status = "fait"
    else:
        status = "non_fait"

    try:
        comment = traduire_francais((data.get("comment") or "")[:2000])
        anomaly_comment = traduire_francais(
            (data.get("anomaly_comment") or "")[:2000]
        )

        photo_data = None
        photo_mime = None

        if has_anomaly and photo:
            photo_data = photo.read()
            photo_mime = photo.mimetype or "image/jpeg"

            if len(photo_data) > 5 * 1024 * 1024:
                return jsonify(error="La photo ne doit pas dépasser 5 Mo."), 400



        with db() as conn:
            allowed = conn.execute(
                """
                SELECT 1 FROM assignments
                WHERE user_id=%s AND room_id=%s AND active=TRUE
                """,
                (u["id"], room_id)
            ).fetchone()

            if u["role"] == "agent" and not allowed:
                return jsonify(error="Ce local ne vous est pas attribué."), 403

            if u["role"] == "admin" and not allowed:
                return jsonify(error="Affectez ce local à un agent avant de saisir un suivi."), 400

            room = conn.execute("""
                SELECT r.code,r.building,r.floor,r.room_type,
                       s.name site,a.name area
                FROM rooms r
                JOIN sites s ON s.id=r.site_id
                LEFT JOIN areas a ON a.id=r.area_id
                WHERE r.id=%s
            """, (room_id,)).fetchone()

            if not room:
                return jsonify(error="Local introuvable."), 404

            cons = {k: (None, None) for k in CONS_KEYS}

            if performed:
                given = data.get("consumables") or {}

                if isinstance(given, str):
                    given = json.loads(given)

                for k in consumables_for(room["room_type"]):
                    g = given.get(k) or {}
                    v = g.get("value")
                    note = (g.get("note") or "").strip()[:500]

                    if v not in CONS_VALUES:
                        return jsonify(error=f"Indiquez si « {CONS_LABELS[k]} » a été changé."), 400

                    if v == "autre" and not note:
                        return jsonify(error=f"Précisez la raison pour « {CONS_LABELS[k]} »."), 400

                    if note:
                        note = traduire_francais(note)

                    cons[k] = (v, note if note else None)
                    
            existing_photo = False

            if work_id:
                existing = conn.execute(f"""
                    SELECT id, (photo IS NOT NULL) AS has_photo
                    FROM work_logs
                    WHERE id=%s
                      AND user_id=%s
                      AND room_id=%s
                      AND work_date={TODAY}
                """, (work_id, u["id"], room_id)).fetchone()

                if not existing:
                    return jsonify(error="Intervention introuvable."), 404

                existing_photo = existing["has_photo"]

            if has_anomaly and not anomaly_comment and not photo_data and not existing_photo:
                return jsonify(error="Ajoutez un commentaire ou une photo pour décrire l'anomalie."), 400

            if work_id:
                conn.execute(f"""
                    UPDATE work_logs SET
                        status=%s,
                        comment=%s,
                        site_name=%s,
                        building=%s,
                        floor=%s,
                        area_name=%s,
                        room_type=%s,
                        room_code=%s,
                        gel=%s,
                        essuie=%s,
                        papier=%s,
                        gel_note=%s,
                        essuie_note=%s,
                        papier_note=%s,
                        photo=CASE WHEN %s THEN COALESCE(%s,photo) ELSE NULL END,
                        photo_mime=CASE WHEN %s THEN COALESCE(%s,photo_mime) ELSE NULL END,
                        performed=%s,
                        has_anomaly=%s,
                        anomaly_comment=%s,
                        updated_at=NOW()
                    WHERE id=%s
                    AND user_id=%s
                """, (
                    status, comment,
                    room["site"], room["building"], room["floor"],
                    room["area"], room["room_type"], room["code"],
                    cons["gel"][0], cons["essuie"][0], cons["papier"][0],
                    cons["gel"][1], cons["essuie"][1], cons["papier"][1],
                    has_anomaly, photo_data,
                    has_anomaly, photo_mime,
                    performed, has_anomaly, anomaly_comment,
                    work_id, u["id"]
                ))

            else:
                conn.execute(f"""
                    INSERT INTO work_logs(
                        user_id,room_id,work_date,status,comment,
                        site_name,building,floor,area_name,room_type,room_code,
                        gel,essuie,papier,gel_note,essuie_note,papier_note,
                        photo,photo_mime,performed,has_anomaly,anomaly_comment
                    )
                    VALUES(
                        %s,%s,{TODAY},%s,%s,%s,%s,%s,%s,%s,%s,
                        %s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s
                    )
                """, (
                    u["id"], room_id, status, comment,
                    room["site"], room["building"], room["floor"],
                    room["area"], room["room_type"], room["code"],
                    cons["gel"][0], cons["essuie"][0], cons["papier"][0],
                    cons["gel"][1], cons["essuie"][1], cons["papier"][1],
                    photo_data, photo_mime, performed, has_anomaly, anomaly_comment
                ))

    except ValueError as e:
        return jsonify(error=str(e)), 503

    return jsonify(ok=True)





# ---------------------------------------------------------------- Données admin
@app.get("/api/admin/data")
@admin_required
def admin_data():
    with db() as conn:
        sites=conn.execute("SELECT * FROM sites ORDER BY name").fetchall()
        areas=conn.execute("SELECT a.*,s.name site_name FROM areas a JOIN sites s ON s.id=a.site_id ORDER BY s.name,a.name").fetchall()
        users=conn.execute("SELECT id,username,email,matricule,nom,prenom,telephone,active,created_at FROM users WHERE role='agent' ORDER BY username").fetchall()
        rooms=conn.execute("""SELECT r.*,s.name site_name,a.name area_name FROM rooms r
          JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id ORDER BY s.name,r.building,r.floor,a.name,r.code""").fetchall()
        assignments=conn.execute("""SELECT x.id,x.user_id,x.room_id,u.username,u.matricule,u.nom,u.prenom,r.code,r.name,r.room_type,r.building,r.floor,
          s.name site_name,r.area_id,a.name area_name
          FROM assignments x JOIN users u ON u.id=x.user_id JOIN rooms r ON r.id=x.room_id
          JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id WHERE x.active=TRUE ORDER BY u.username,r.code""").fetchall()
    return jsonify(sites=sites,areas=areas,agents=users,rooms=rooms,assignments=assignments)

# ---------------------------------------------------------------- Agents
@app.post("/api/admin/agents")
@admin_required
def add_agent():
    d=request.get_json(force=True)
    nom,prenom=(d.get("nom") or "").strip(),(d.get("prenom") or "").strip()
    email=(d.get("email") or "").strip() or None
    if not nom or not prenom: return jsonify(error="Nom et prénom obligatoires."),400
    if email and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email): return jsonify(error="Adresse e-mail invalide."),400
    try:
        with db() as conn:
            mat=next_matricule(conn)
            row=conn.execute("""INSERT INTO users(username,email,password_hash,password_enc,must_change,role,matricule,nom,prenom,telephone)
              VALUES(%s,%s,%s,%s,TRUE,'agent',%s,%s,%s,%s) RETURNING id,username,email,matricule,nom,prenom,telephone""",
              (mat,email,generate_password_hash(PROVISIONAL),enc(PROVISIONAL),mat,nom,prenom,(d.get("telephone") or "").strip() or None)).fetchone()
        return jsonify(agent=row,temporary_password=PROVISIONAL),201
    except psycopg.errors.UniqueViolation:
        return jsonify(error="Cette adresse e-mail existe déjà."),409

@app.patch("/api/admin/agents/<int:uid>")
@admin_required
def edit_agent(uid):
    d = request.get_json(force=True)
    pw = d.get("password") or ""

    if pw and len(pw) < MIN_PWD:
        return jsonify(error=f"Le code doit contenir au moins {MIN_PWD} caractères."), 400

    try:
        with db() as conn:
            cur = conn.execute(
                "SELECT * FROM users WHERE id=%s AND role='agent'",
                (uid,)
            ).fetchone()

            if not cur:
                return jsonify(error="Agent introuvable."), 404

            pick = lambda k, old: (
                (d.get(k) or "").strip() if k in d else (old or "")
            )

            conn.execute(
                """UPDATE users
                   SET active=%s,email=%s,nom=%s,prenom=%s,telephone=%s
                   WHERE id=%s""",
                (
                    bool(d.get("active", cur["active"])),
                    pick("email", cur["email"]) or None,
                    pick("nom", cur["nom"]),
                    pick("prenom", cur["prenom"]),
                    pick("telephone", cur["telephone"]) or None,
                    uid
                )
            )

            if pw:
                set_password(conn, uid, pw, False)

    except psycopg.errors.UniqueViolation:
        return jsonify(error="Cette adresse e-mail est déjà utilisée."), 409

    return jsonify(ok=True)



@app.delete("/api/admin/agents/<int:uid>")
@admin_required
def delete_agent(uid):
    with db() as conn:
        agent = conn.execute(
            "SELECT id FROM users WHERE id=%s AND role='agent'",
            (uid,)
        ).fetchone()

        if not agent:
            return jsonify(error="Agent introuvable."), 404

        conn.execute(
            "DELETE FROM assignments WHERE user_id=%s",
            (uid,)
        )

        conn.execute(
            "UPDATE users SET active=FALSE WHERE id=%s AND role='agent'",
            (uid,)
        )

    return jsonify(ok=True)


@app.post("/api/admin/agents/<int:uid>/reset-code")
@admin_required
def reset_agent_code(uid):
    with db() as conn:
        if not conn.execute("SELECT 1 FROM users WHERE id=%s AND role='agent'",(uid,)).fetchone():
            return jsonify(error="Agent introuvable."),404
        set_password(conn,uid,PROVISIONAL,True)
    return jsonify(ok=True,temporary_password=PROVISIONAL)

@app.get("/api/admin/agents/codes")
@admin_required
def agents_codes():
    with db() as conn:
        rows=conn.execute("""SELECT id,COALESCE(matricule,username) matricule,COALESCE(nom,'') nom,COALESCE(prenom,'') prenom,
          password_enc,must_change,active FROM users WHERE role='agent' ORDER BY COALESCE(matricule,username)""").fetchall()
    for r in rows: r["code"]=dec(r.pop("password_enc"))
    return jsonify(rows=rows,available=_fernet is not None)

# ---------------------------------------------------------------- Sites / zones / locaux
@app.post("/api/admin/sites")
@admin_required
def add_site():
    name=(request.get_json(force=True).get("name") or "").strip()
    if not name:return jsonify(error="Nom obligatoire."),400
    try:
        with db() as conn: row=conn.execute("INSERT INTO sites(name) VALUES(%s) RETURNING *",(name,)).fetchone()
        return jsonify(site=row),201
    except psycopg.errors.UniqueViolation:return jsonify(error="Ce site existe déjà."),409

@app.delete("/api/admin/sites/<int:sid>")
@admin_required
def delete_site(sid):
    with db() as conn:   # supprime aussi les zones, locaux et affectations du site ; l'historique est conservé
        conn.execute("DELETE FROM sites WHERE id=%s",(sid,))
    return jsonify(ok=True)

@app.post("/api/admin/areas")
@admin_required
def add_area():
    d=request.get_json(force=True)
    name=(d.get("name") or "").strip()
    if not name: return jsonify(error="Nom obligatoire."),400
    try:
        with db() as conn:
            row=conn.execute("INSERT INTO areas(site_id,name) VALUES(%s,%s) RETURNING *",(d.get("site_id"),name)).fetchone()
        return jsonify(area=row),201
    except psycopg.errors.UniqueViolation:return jsonify(error="Cette zone existe déjà sur ce site."),409

@app.delete("/api/admin/areas/<int:aid>")
@admin_required
def delete_area(aid):
    with db() as conn: conn.execute("DELETE FROM areas WHERE id=%s",(aid,))   # les locaux de la zone restent, sans zone
    return jsonify(ok=True)

@app.post("/api/admin/rooms")
@admin_required
def add_room():
    d=request.get_json(force=True)
    code=(d.get("code") or "").strip()
    if not code: return jsonify(error="Le numéro / nom du local est obligatoire."),400
    try:
        with db() as conn:
            row=conn.execute("""INSERT INTO rooms(site_id,area_id,building,floor,code,name,room_type)
              VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
              (d.get("site_id"),d.get("area_id") or None,(d.get("building") or "").strip(),(d.get("floor") or "").strip(),code,
               (d.get("name") or "").strip() or code,((d.get("room_type") or "CHAMBRES").strip().upper()))).fetchone()
        return jsonify(room=row),201
    except psycopg.errors.UniqueViolation:return jsonify(error="Ce local existe déjà (même site, bâtiment, étage et numéro)."),409

@app.delete("/api/admin/rooms/<int:rid>")
@admin_required
def delete_room(rid):
    with db() as conn: conn.execute("DELETE FROM rooms WHERE id=%s",(rid,))
    return jsonify(ok=True)

@app.post("/api/admin/rooms/delete")
@admin_required
def delete_rooms():
    try: ids=[int(x) for x in request.get_json(force=True).get("ids",[])]
    except (TypeError,ValueError): return jsonify(error="Sélection invalide."),400
    if not ids: return jsonify(error="Aucun local sélectionné."),400
    with db() as conn: conn.execute("DELETE FROM rooms WHERE id=ANY(%s)",(ids,))
    return jsonify(ok=True,deleted=len(ids))

# ---------------------------------------------------------------- Affectations
@app.post("/api/admin/assignments")
@admin_required
def assign_room():
    d=request.get_json(force=True)
    with db() as conn:
        row=conn.execute("""INSERT INTO assignments(user_id,room_id) VALUES(%s,%s)
          ON CONFLICT(user_id,room_id) DO UPDATE SET active=TRUE RETURNING *""",
          (d.get("user_id"),d.get("room_id"))).fetchone()
    return jsonify(assignment=row),201

@app.delete("/api/admin/assignments/<int:aid>")
@admin_required
def unassign(aid):
    with db() as conn: conn.execute("DELETE FROM assignments WHERE id=%s",(aid,))
    return jsonify(ok=True)
@app.delete("/api/admin/agents/<int:uid>/assignments")
@admin_required
def unassign_all_agent(uid):
    with db() as conn:
        agent = conn.execute(
            "SELECT id FROM users WHERE id=%s AND role='agent'",
            (uid,)
        ).fetchone()

        if not agent:
            return jsonify(error="Agent introuvable."), 404

        result = conn.execute(
            "DELETE FROM assignments WHERE user_id=%s",
            (uid,)
        )

    return jsonify(ok=True, deleted=result.rowcount)
    
@app.post("/api/admin/assignments/bulk")
@admin_required
def assign_bulk():
    d=request.get_json(force=True)
    try:
        uid=int(d.get("user_id")); ids=list(dict.fromkeys(int(x) for x in d.get("room_ids",[])))
    except (ValueError,TypeError): return jsonify(error="Agent ou locaux invalides."),400
    if not ids or len(ids)>1000:return jsonify(error="Sélectionnez de 1 à 1 000 locaux."),400
    with db() as conn:
        agent=conn.execute("SELECT id FROM users WHERE id=%s AND role='agent' AND active=TRUE",(uid,)).fetchone()
        valid=conn.execute("SELECT id FROM rooms WHERE id=ANY(%s) AND active=TRUE",(ids,)).fetchall()
        if not agent or len(valid)!=len(ids):return jsonify(error="Agent ou local inexistant."),400
        for rid in ids:
            conn.execute("INSERT INTO assignments(user_id,room_id) VALUES(%s,%s) ON CONFLICT(user_id,room_id) DO UPDATE SET active=TRUE",(uid,rid))
    return jsonify(ok=True,assigned=len(ids))

# ---------------------------------------------------------------- CSV : modèles, imports, exports
TEMPLATES={
    "agents":(["matricule","nom","prenom","telephone","mail"],"modele_agents.csv"),
    "locaux":(["site","etage","batiment","zone","type_local","numero"],"modele_locaux.csv"),
    "affectations":(["matricule","nom","prenom","site","batiment","etage","zone","type_local","numero"],"modele_affectations.csv"),
}

@app.get("/api/admin/templates/<name>.csv")
@admin_required
def template_csv(name):
    if name not in TEMPLATES: return jsonify(error="Modèle inconnu."),404
    fields,fn=TEMPLATES[name]
    return csv_response(fields,[],fn)

HEADER_ALIASES={"type":"type_local","type_de_local":"type_local","typelocal":"type_local","secteur":"zone","code":"numero","local":"numero",
    "code_local":"numero","numero_local":"numero","email":"mail","e_mail":"mail","adresse_mail":"mail","adresse_e_mail":"mail",
    "tel":"telephone","telephone_portable":"telephone","phone":"telephone","immeuble":"batiment","niveau":"etage"}

def parse_csv_upload():
    f=request.files.get("file")
    if not f or not (f.filename or "").lower().endswith(".csv"):
        raise ValueError("Sélectionnez un fichier CSV.")
    raw=f.read()
    if len(raw)>3_000_000: raise ValueError("Fichier trop volumineux (3 Mo maximum).")
    try:
        try: text=raw.decode("utf-8-sig")
        except UnicodeDecodeError: text=raw.decode("cp1252")      # CSV enregistré depuis Excel
        lines=text.splitlines()
        first=lines[0] if lines else ""
        delimiter=";" if first.count(";")>=first.count(",") else ","
        reader=csv.DictReader(io.StringIO(text),delimiter=delimiter)
        def key(k):
            k=re.sub(r"[^a-z0-9]+","_",norm(k).lower()).strip("_")
            return HEADER_ALIASES.get(k,k)
        rows=[{key(k):(v or "").strip() for k,v in row.items() if k} for row in reader]
        rows=[r for r in rows if any(r.values())]
        return {key(k) for k in (reader.fieldnames or []) if k},rows
    except (UnicodeError,csv.Error,IndexError) as e:
        raise ValueError("CSV invalide. Enregistrez le fichier en CSV UTF-8.") from e

def get_site(conn,name):
    r=conn.execute("SELECT id FROM sites WHERE lower(name)=lower(%s)",(name,)).fetchone()
    return r["id"] if r else conn.execute("INSERT INTO sites(name) VALUES(%s) RETURNING id",(name,)).fetchone()["id"]

def get_area(conn,site_id,name):
    r=conn.execute("SELECT id FROM areas WHERE site_id=%s AND lower(name)=lower(%s)",(site_id,name)).fetchone()
    return r["id"] if r else conn.execute("INSERT INTO areas(site_id,name) VALUES(%s,%s) RETURNING id",(site_id,name)).fetchone()["id"]

@app.post("/api/admin/import/rooms")
@admin_required
def import_rooms():
    try:
        fields, rows = parse_csv_upload()
    except ValueError as e:
        return jsonify(error=str(e)), 400

    if not {"site", "type_local"}.issubset(fields):
        return jsonify(
            error="Colonnes attendues : site, etage, batiment, zone, type_local (facultatif : numero)."
        ), 400

    if len(rows) > 5000:
        return jsonify(error="Maximum 5 000 locaux par import."), 400

    count = 0
    errors = []
    rank = {}

    with db() as conn:

        # Charger les sites existants
        sites = {
            r["name"].lower(): r["id"]
            for r in conn.execute("SELECT id, name FROM sites").fetchall()
        }

        # Charger les zones existantes
        areas = {
            (r["site_id"], r["name"].lower()): r["id"]
            for r in conn.execute(
                "SELECT id, site_id, name FROM areas"
            ).fetchall()
        }

        batch = []

        def save_batch():
            nonlocal count, batch

            if not batch:
                return

            sql = """
                INSERT INTO rooms(
                    site_id, area_id, building, floor,
                    code, name, room_type
                )
                VALUES (%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT(site_id,building,floor,code)
                DO UPDATE SET
                    area_id=EXCLUDED.area_id,
                    name=EXCLUDED.name,
                    room_type=EXCLUDED.room_type,
                    active=TRUE
            """

            try:
                with conn.transaction():
                    with conn.cursor() as cur:
                        cur.executemany(sql, batch)

                count += len(batch)

            except Exception as e:
                errors.append(
                    f"Erreur lors de l'enregistrement du lot : {str(e)[:130]}"
                )

            batch = []

        for line, d in enumerate(rows, 2):

            if not d.get("site") or not d.get("type_local"):
                errors.append(
                    f"Ligne {line} : site ou type de local manquant"
                )
                continue

            try:
                site_name = d["site"].strip()
                site_key = site_name.lower()

                if site_key not in sites:
                    with conn.transaction():
                        site_id = conn.execute(
                            "INSERT INTO sites(name) VALUES(%s) RETURNING id",
                            (site_name,)
                        ).fetchone()["id"]

                    sites[site_key] = site_id

                site = sites[site_key]

                zone = d.get("zone", "").strip()
                area = None

                if zone:
                    area_key = (site, zone.lower())

                    if area_key not in areas:
                        with conn.transaction():
                            area_id = conn.execute(
                                """
                                INSERT INTO areas(site_id,name)
                                VALUES(%s,%s)
                                RETURNING id
                                """,
                                (site, zone)
                            ).fetchone()["id"]

                        areas[area_key] = area_id

                    area = areas[area_key]

                typ = d["type_local"].strip().upper()
                bat = d.get("batiment", "")
                et = d.get("etage", "")

                gk = (
                    site_name.lower(),
                    bat.lower(),
                    et.lower(),
                    zone.lower(),
                    typ
                )

                rank[gk] = rank.get(gk, 0) + 1

                label = d.get("numero") or f"{typ} {rank[gk]}"

                batch.append(
                    (site, area, bat, et, label, label, typ)
                )

                if len(batch) >= 200:
                    save_batch()

            except Exception as e:
                errors.append(
                    f"Ligne {line} : {str(e)[:130]}"
                )

        save_batch()

    return jsonify(
        imported=count,
        errors=errors[:50],
        total_errors=len(errors)
    )

@app.get("/api/admin/export/rooms.csv")
@admin_required
def export_rooms():
    with db() as conn:
        rows=conn.execute("""SELECT s.name site,r.floor etage,r.building batiment,COALESCE(a.name,'') zone,r.room_type type_local,r.code numero
          FROM rooms r JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id ORDER BY s.name,r.building,r.floor,a.name,r.code""").fetchall()
    return csv_response(TEMPLATES["locaux"][0],rows,"locaux.csv")

@app.post("/api/admin/import/agents")
@admin_required
def import_agents():
    try: fields,rows=parse_csv_upload()
    except ValueError as e: return jsonify(error=str(e)),400
    if not {"nom","prenom"}.issubset(fields):
        return jsonify(error="Colonnes attendues : nom, prenom, telephone, mail (le matricule est généré automatiquement)."),400
    if len(rows)>1000:return jsonify(error="Maximum 1 000 agents par import."),400
    created=[];errors=[]
    ph,pe=generate_password_hash(PROVISIONAL),enc(PROVISIONAL)      # même code provisoire pour tous
    with db() as conn:
        for line,d in enumerate(rows,2):
            nom,prenom,mail,tel=(d.get(k,"") for k in ("nom","prenom","mail","telephone"))
            if not nom or not prenom or (mail and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",mail)):
                errors.append(f"Ligne {line} : nom/prénom manquant ou e-mail invalide");continue
            try:
                with conn.transaction():
                    mat=next_matricule(conn)
                    conn.execute("""INSERT INTO users(username,email,password_hash,password_enc,must_change,role,matricule,nom,prenom,telephone)
                        VALUES(%s,%s,%s,%s,TRUE,'agent',%s,%s,%s,%s)""",(mat,mail or None,ph,pe,mat,nom,prenom,tel or None))
                created.append(dict(matricule=mat,nom=nom,prenom=prenom,telephone=tel,mail=mail,identifiant=mat,mot_de_passe_provisoire=PROVISIONAL))
            except psycopg.errors.UniqueViolation:
                errors.append(f"Ligne {line} : e-mail déjà enregistré")
    return jsonify(imported=len(created),created=created,errors=errors[:50],total_errors=len(errors))

@app.get("/api/admin/export/agents.csv")
@admin_required
def export_agents():
    with db() as conn:
        rows=conn.execute("""SELECT COALESCE(matricule,username) matricule,COALESCE(nom,'') nom,COALESCE(prenom,'') prenom,
          COALESCE(telephone,'') telephone,COALESCE(email,'') mail FROM users WHERE role='agent' ORDER BY COALESCE(matricule,username)""").fetchall()
    return csv_response(["matricule","nom","prenom","telephone","mail"],rows,"agents.csv")

@app.post("/api/admin/import/assignments")
@admin_required
def import_assignments():
    try:fields,rows=parse_csv_upload()
    except ValueError as e:return jsonify(error=str(e)),400
    if not {"matricule","site","type_local"}.issubset(fields):
        return jsonify(error="Colonnes attendues : matricule, nom, prenom, site, batiment, etage, zone, type_local (facultatif : numero)."),400
    if len(rows)>5000:return jsonify(error="Maximum 5 000 lignes par import."),400
    count=0;rooms_n=0;errors=[]
    with db() as conn:
        for line,d in enumerate(rows,2):
            u=conn.execute("SELECT id FROM users WHERE (matricule=%s OR username=%s) AND role='agent' AND active=TRUE",(d.get('matricule'),d.get('matricule'))).fetchone()
            if not u:errors.append(f"Ligne {line} : matricule « {d.get('matricule','')} » introuvable");continue
            q="""SELECT r.id FROM rooms r JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id
                 WHERE r.active=TRUE AND lower(s.name)=lower(%s) AND upper(r.room_type)=%s"""
            p=[d.get("site",""),d.get("type_local","").upper()]
            for col,sql in (("batiment","lower(r.building)=lower(%s)"),("etage","lower(r.floor)=lower(%s)"),("zone","lower(a.name)=lower(%s)"),("numero","lower(r.code)=lower(%s)")):
                if d.get(col): q+=" AND "+sql;p.append(d[col])
            found=conn.execute(q,p).fetchall()
            if not found:errors.append(f"Ligne {line} : aucun local ne correspond (site, bâtiment, étage, zone, type)");continue
            for r in found:
                conn.execute("INSERT INTO assignments(user_id,room_id) VALUES(%s,%s) ON CONFLICT(user_id,room_id) DO UPDATE SET active=TRUE",(u['id'],r['id']))
            count+=1;rooms_n+=len(found)
    return jsonify(imported=count,rooms=rooms_n,errors=errors[:50],total_errors=len(errors))

@app.get("/api/admin/export/assignments.csv")
@admin_required
def export_assignments():
    with db() as conn:
        rows=conn.execute("""SELECT COALESCE(u.matricule,u.username) matricule,COALESCE(u.nom,'') nom,COALESCE(u.prenom,'') prenom,
          s.name site,r.building batiment,r.floor etage,COALESCE(a.name,'') zone,r.room_type type_local,r.code numero
          FROM assignments x JOIN users u ON u.id=x.user_id JOIN rooms r ON r.id=x.room_id
          JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id
          WHERE x.active=TRUE ORDER BY u.matricule,s.name,r.building,r.floor,a.name,r.code""").fetchall()
    return csv_response(TEMPLATES["affectations"][0],rows,"affectations.csv")

# ---------------------------------------------------------------- Historique & statistiques
DATE_RE=re.compile(r"\d{4}-\d{2}-\d{2}")


@app.get("/api/outgoing-rooms")
@login_required
def outgoing_rooms():
    with db() as conn:
        rows = conn.execute("""
            SELECT
                r.id,
                r.code,
                r.building,
                r.floor,
                r.room_type,
                r.active,
                s.name AS site_name
            FROM rooms r
            LEFT JOIN sites s ON s.id = r.site_id
            ORDER BY r.code
        """).fetchall()

    rooms = [dict(r) for r in rows]

    for room in rooms:
        room["consumables"] = consumables_for(room["room_type"])

    return jsonify(rooms=rooms)




@app.post("/api/outgoing-room")
@login_required
def save_outgoing_room():
    u = current_user()

    if request.is_json:
        data = request.get_json(force=True)
        photo = None
    else:
        data = request.form
        photo = request.files.get("photo")

    try:
        room_id = int(data.get("room_id"))
    except (TypeError, ValueError):
        return jsonify(error="Veuillez sélectionner une chambre."), 400

    def parse_bool(value):
        if isinstance(value, bool):
            return value
        if value is None:
            return None
        value = str(value).strip().lower()
        if value in ("true", "1", "oui", "yes"):
            return True
        if value in ("false", "0", "non", "no"):
            return False
        return None

    performed = parse_bool(data.get("performed"))
    has_anomaly = parse_bool(data.get("has_anomaly"))

    if performed is None or has_anomaly is None:
        return jsonify(error="Indiquez si la chambre est réalisée et si une anomalie est présente."), 400

    if has_anomaly:
        status = "anomalie"
    elif performed:
        status = "fait"
    else:
        status = "non_fait"

    try:
        comment = traduire_francais(
            (data.get("comment") or "")[:2000]
        )
        anomaly_comment = traduire_francais(
            (data.get("anomaly_comment") or "")[:2000]
        )

        if performed is False and not comment.strip():
            return jsonify(error="Expliquez pourquoi la chambre n'a pas été réalisée."), 400

        photo_data = None
        photo_mime = None

        if has_anomaly and photo:
            photo_data = photo.read()
            photo_mime = photo.mimetype or "image/jpeg"

            if len(photo_data) > 5 * 1024 * 1024:
                return jsonify(error="La photo ne doit pas dépasser 5 Mo."), 400

        if has_anomaly and not anomaly_comment.strip() and not photo_data:
            return jsonify(error="Ajoutez un commentaire ou une photo pour décrire l'anomalie."), 400

        with db() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(7003)")

            room = conn.execute("""
                SELECT
                    r.id,
                    r.code,
                    r.building,
                    r.floor,
                    r.room_type,
                    s.name AS site_name,
                    a.name AS area_name
                FROM rooms r
                JOIN sites s ON s.id = r.site_id
                LEFT JOIN areas a ON a.id = r.area_id
                WHERE r.id = %s
                  AND r.active = TRUE
                  AND LOWER(COALESCE(r.room_type, '')) LIKE '%%chambre%%'
            """, (room_id,)).fetchone()

            if not room:
                return jsonify(error="Cette chambre est introuvable, inactive ou n'est pas de type chambre."), 404

            deja_faite = conn.execute("""
                SELECT 1
                FROM work_logs
                WHERE room_id = %s
                  AND work_date = (""" + TODAY + """)
                  AND comment LIKE '[CHAMBRE SORTANTE]%%'
            """, (room_id,)).fetchone()

            if deja_faite:
                return jsonify(error="Cette chambre sortante est déjà enregistrée aujourd'hui."), 409

            cons = {k: (None, None) for k in CONS_KEYS}

            if performed:
                given = data.get("consumables") or {}

                if isinstance(given, str):
                    given = json.loads(given)

                for k in consumables_for(room["room_type"]):
                    g = given.get(k) or {}
                    v = g.get("value")
                    note = (g.get("note") or "").strip()[:500]

                    if v not in CONS_VALUES:
                        return jsonify(error=f"Indiquez si « {CONS_LABELS[k]} » a été changé."), 400

                    if v == "autre" and not note:
                        return jsonify(error=f"Précisez la raison pour « {CONS_LABELS[k]} »."), 400

                    if note:
                        note = traduire_francais(note)

                    cons[k] = (v, note if note else None)

            outgoing_comment = "[CHAMBRE SORTANTE]"
            if comment.strip():
                outgoing_comment += " " + comment.strip()

            conn.execute("""
                INSERT INTO work_logs (
                    user_id, room_id, work_date, status, comment,
                    site_name, building, floor, area_name,
                    room_type, room_code,
                    gel, essuie, papier,
                    gel_note, essuie_note, papier_note,
                    photo, photo_mime,
                    performed, has_anomaly, anomaly_comment
                )
                VALUES (
                    %s, %s, (""" + TODAY + """), %s, %s,
                    %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s
                )
            """, (
                u["id"],
                room_id,
                status,
                outgoing_comment,
                room["site_name"],
                room["building"],
                room["floor"],
                room["area_name"],
                room["room_type"],
                room["code"],
                cons["gel"][0],
                cons["essuie"][0],
                cons["papier"][0],
                cons["gel"][1],
                cons["essuie"][1],
                cons["papier"][1],
                photo_data,
                photo_mime,
                performed,
                has_anomaly,
                anomaly_comment
            ))

    except ValueError as e:
        return jsonify(error=str(e)), 503

    return jsonify(ok=True, message="Chambre sortante enregistrée avec succès.")



@app.get("/api/admin/history")
@admin_required
def history():
    a = request.args
    day, dfrom, dto = a.get("day", ""), a.get("date_from", ""), a.get("date_to", "")
    where, params = [], []

    if day == "today":
        where.append(f"w.work_date={TODAY}")
    elif DATE_RE.fullmatch(day):
        where.append("w.work_date=%s")
        params.append(day)

    if DATE_RE.fullmatch(dfrom):
        where.append("w.work_date>=%s")
        params.append(dfrom)

    if DATE_RE.fullmatch(dto):
        where.append("w.work_date<=%s")
        params.append(dto)

    inner = "SELECT w.* FROM work_logs w" + (
        " WHERE " + " AND ".join(where) if where else ""
    )

    if a.get("latest") == "1":
        inner = f"""
            SELECT DISTINCT ON (
                x.user_id, COALESCE(x.room_id,-x.id), x.work_date
            ) x.*
            FROM ({inner}) x
            ORDER BY
                x.user_id,
                COALESCE(x.room_id,-x.id),
                x.work_date,
                x.updated_at DESC
        """

    outer, op = [], []

    if a.get("status") in STATUSES:
        outer.append("w.status=%s")
        op.append(a["status"])

    if a.get("type"):
        outer.append(
            "upper(COALESCE(w.room_type,r.room_type,'')) LIKE %s"
        )
        op.append("%" + norm(a["type"]) + "%")

    try:
        limit = min(int(a.get("limit", "5000")), 20000)
    except ValueError:
        limit = 5000

    sql = f"""
        SELECT
            w.id,
            to_char(w.updated_at AT TIME ZONE 'Europe/Paris','DD/MM/YYYY HH24:MI') validated_at,
            to_char(w.work_date,'DD/MM/YYYY') work_date,
            COALESCE(u.matricule,u.username) matricule,
            COALESCE(u.nom,'') nom,
            COALESCE(u.prenom,'') prenom,
            COALESCE(w.site_name,s.name,'') site,
            COALESCE(w.building,r.building,'') building,
            COALESCE(w.floor,r.floor,'') floor,
            COALESCE(w.area_name,a.name,'') zone,
            COALESCE(w.room_type,r.room_type,'') room_type,
            COALESCE(w.room_code,r.code,'') room_code,

            w.status,
            w.performed,
            w.has_anomaly,
            COALESCE(w.comment,'') comment,
            COALESCE(w.anomaly_comment,'') anomaly_comment,

            w.gel,
            w.essuie,
            w.papier,
            w.gel_note,
            w.essuie_note,
            w.papier_note,

            CASE WHEN w.photo IS NOT NULL THEN TRUE ELSE FALSE END has_photo

        FROM ({inner}) w
        JOIN users u ON u.id=w.user_id
        LEFT JOIN rooms r ON r.id=w.room_id
        LEFT JOIN sites s ON s.id=r.site_id
        LEFT JOIN areas a ON a.id=r.area_id

        {"WHERE " + " AND ".join(outer) if outer else ""}
        ORDER BY w.updated_at DESC
        LIMIT %s
    """

    with db() as conn:
        rows = conn.execute(sql, params + op + [limit]).fetchall()

    return jsonify(rows=rows)

@app.get("/api/admin/work-photo/<int:work_id>")
@admin_required
def admin_work_photo(work_id):
    from flask import Response

    with db() as conn:
        row = conn.execute(
            "SELECT photo, photo_mime FROM work_logs WHERE id=%s",
            (work_id,)
        ).fetchone()

    if not row or not row["photo"]:
        return jsonify(error="Photo introuvable."), 404

    return Response(row["photo"], mimetype=row["photo_mime"] or "image/jpeg")



@app.get("/api/admin/stats")
@admin_required
def stats():
    d1 = request.args.get("date_from") if DATE_RE.fullmatch(request.args.get("date_from", "")) else None
    d2 = request.args.get("date_to") if DATE_RE.fullmatch(request.args.get("date_to", "")) else None

    cte = f"""WITH l AS (
        SELECT DISTINCT ON (
            w.user_id,
            COALESCE(w.room_id,-w.id),
            w.work_date
        )
            w.user_id,
            w.work_date,
            w.status,
            w.performed,
            w.has_anomaly,
            w.gel,
            w.essuie,
            w.papier,
            COALESCE(w.site_name,s.name,'') site,
            COALESCE(w.room_type,r.room_type,'') rtype,
            COALESCE(w.area_name,a.name,'') zone,
            COALESCE(w.floor,r.floor,'') floor
        FROM work_logs w
        LEFT JOIN rooms r ON r.id=w.room_id
        LEFT JOIN sites s ON s.id=r.site_id
        LEFT JOIN areas a ON a.id=r.area_id
        WHERE w.work_date BETWEEN
            COALESCE(%s::date,{TODAY}-29)
            AND COALESCE(%s::date,{TODAY})
        ORDER BY
            w.user_id,
            COALESCE(w.room_id,-w.id),
            w.work_date,
            w.updated_at DESC
    ) """

    def q(conn, sql):
        return conn.execute(cte + sql, (d1, d2)).fetchall()

    def cons_by(conn, col):
        return q(conn, " UNION ALL ".join(
            f"SELECT {col} k,'{c}' c,{c} v,COUNT(*) n FROM l WHERE {c} IS NOT NULL GROUP BY 1,3"
            for c in CONS_KEYS
        ))

    with db() as conn:
        out = dict(
            range=conn.execute(
                f"""SELECT
                    to_char(COALESCE(%s::date,{TODAY}-29),'YYYY-MM-DD') d1,
                    to_char(COALESCE(%s::date,{TODAY}),'YYYY-MM-DD') d2""",
                (d1, d2)
            ).fetchone(),

            totals=q(conn, "SELECT status,COUNT(*) n FROM l GROUP BY status"),

            performed_totals=q(conn, """
                SELECT performed,COUNT(*) n
                FROM l
                WHERE performed IS NOT NULL
                GROUP BY performed
            """),

            anomaly_totals=q(conn, """
                SELECT has_anomaly,COUNT(*) n
                FROM l
                WHERE has_anomaly IS NOT NULL
                GROUP BY has_anomaly
            """),

            days=q(conn, """
                SELECT to_char(work_date,'YYYY-MM-DD') k,
                       performed,
                       has_anomaly,
                       COUNT(*) n
                FROM l
                GROUP BY 1,2,3
                ORDER BY 1
            """),

            sites=q(conn, """
                SELECT site k,performed,has_anomaly,COUNT(*) n
                FROM l
                GROUP BY 1,2,3
            """),

            types=q(conn, """
                SELECT rtype k,performed,has_anomaly,COUNT(*) n
                FROM l
                GROUP BY 1,2,3
            """),

            agents=q(conn, """
                SELECT
                    COALESCE(u.matricule,u.username)||' · '||
                    COALESCE(u.nom,'')||' '||COALESCE(u.prenom,'') k,
                    l.performed,
                    l.has_anomaly,
                    COUNT(*) n
                FROM l
                JOIN users u ON u.id=l.user_id
                GROUP BY 1,2,3
            """),

            consumables=q(conn, """
                SELECT 'gel' k,gel v,COUNT(*) n
                FROM l WHERE gel IS NOT NULL GROUP BY gel
                UNION ALL
                SELECT 'essuie',essuie,COUNT(*)
                FROM l WHERE essuie IS NOT NULL GROUP BY essuie
                UNION ALL
                SELECT 'papier',papier,COUNT(*)
                FROM l WHERE papier IS NOT NULL GROUP BY papier
            """),

            cons_sites=cons_by(conn,"site"),
            cons_zones=cons_by(conn,"zone"),
            cons_floors=cons_by(conn,"floor"),
        )

    return jsonify(out)


@app.get("/health")
def health(): return {"status":"ok"}

with app.app_context():
    if DATABASE_URL:
        init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT","5000")))
