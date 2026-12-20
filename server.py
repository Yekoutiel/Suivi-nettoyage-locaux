import os, csv, io, secrets, smtplib, re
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
        conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS matricule TEXT")
        conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS nom TEXT")
        conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS prenom TEXT")
        for table,cols in {'users':['telephone TEXT','must_change_password BOOLEAN DEFAULT FALSE'],'rooms':["batiment TEXT DEFAULT ''","etage TEXT DEFAULT ''"],'work_logs':['gel TEXT','essuie_mains TEXT','papier_toilette TEXT']}.items():
            for col in cols:conn.execute(f'ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {col}')
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_matricule_unique ON users(matricule) WHERE matricule IS NOT NULL")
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
        return conn.execute("SELECT id,username,email,role,active,must_change_password FROM users WHERE id=%s", (uid,)).fetchone()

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

@app.get("/")
def index():
    return app.send_static_file("index.html")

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
    return jsonify(ok=True, user={"id":u["id"],"username":u["username"],"role":u["role"]})

@app.post("/api/logout")
@login_required
def logout():
    session.clear()
    return jsonify(ok=True)

@app.post("/api/forgot")
def forgot():
    email = (request.get_json(force=True).get("email") or "").strip().lower()
    # Réponse identique que le compte existe ou non.
    with db() as conn:
        u = conn.execute("SELECT id,email FROM users WHERE lower(email)=lower(%s) AND active=TRUE", (email,)).fetchone()
        if u and u["email"]:
            token = secrets.token_urlsafe(32)
            conn.execute("INSERT INTO password_resets(user_id,token_hash,expires_at) VALUES(%s,%s,%s)",
                         (u["id"], generate_password_hash(token), datetime.now(timezone.utc)+timedelta(minutes=30)))
            base_url = os.environ.get("APP_BASE_URL", request.host_url.rstrip("/"))
            link = f"{base_url}/?reset={token}"
            try: send_reset_email(u["email"], link)
            except Exception:
                app.logger.exception("Échec de l'envoi du mail de réinitialisation")
    return jsonify(message="Si cette adresse correspond à un compte actif, un e-mail de réinitialisation a été envoyé.")

@app.post("/api/reset")
def reset_password():
    data = request.get_json(force=True)
    token, password = data.get("token",""), data.get("password","")
    if len(password) < 10:
        return jsonify(error="Le mot de passe doit contenir au moins 10 caractères."), 400
    with db() as conn:
        rows = conn.execute("""
          SELECT pr.*,u.id AS uid FROM password_resets pr JOIN users u ON u.id=pr.user_id
          WHERE pr.used=FALSE AND pr.expires_at>NOW() ORDER BY pr.id DESC
        """).fetchall()
        match = next((r for r in rows if check_password_hash(r["token_hash"], token)), None)
        if not match: return jsonify(error="Lien invalide ou expiré."), 400
        conn.execute("UPDATE users SET must_change_password=FALSE,password_hash=%s WHERE id=%s",
                     (generate_password_hash(password), match["uid"]))
        conn.execute("UPDATE password_resets SET used=TRUE WHERE id=%s", (match["id"],))
    return jsonify(ok=True)

@app.get("/api/overview")
@login_required
def overview():
    u = current_user()
    with db() as conn:
        if u["role"] == "admin":
            rooms = conn.execute("SELECT COUNT(*) n FROM rooms WHERE active=TRUE").fetchone()["n"]
            agents = conn.execute("SELECT COUNT(*) n FROM users WHERE role='agent' AND active=TRUE").fetchone()["n"]
            logs = conn.execute("SELECT status,COUNT(*) n FROM work_logs WHERE work_date=CURRENT_DATE GROUP BY status").fetchall()
            return jsonify(role="admin", rooms=rooms, agents=agents, today=logs)
        rows = conn.execute("""
          SELECT r.id,r.code,r.name,r.room_type,r.batiment,r.etage,s.name site,a.name area,
            (SELECT status FROM work_logs w WHERE w.room_id=r.id AND w.user_id=%s AND w.work_date=CURRENT_DATE ORDER BY updated_at DESC LIMIT 1) status
          FROM assignments x JOIN rooms r ON r.id=x.room_id JOIN sites s ON s.id=r.site_id
          LEFT JOIN areas a ON a.id=r.area_id
          WHERE x.user_id=%s AND x.active=TRUE AND r.active=TRUE ORDER BY s.name,a.name,r.code
        """, (u["id"],u["id"])).fetchall()
        return jsonify(role="agent", rooms=rows)

@app.post("/api/work")
@login_required
def save_work():
    u=current_user(); data=request.get_json(force=True)
    room_id=data.get("room_id"); status=data.get("status")
    if status not in ("fait","non_fait","anomalie"):
        return jsonify(error="Statut invalide."),400
    with db() as conn:
        allowed = conn.execute("SELECT 1 FROM assignments WHERE user_id=%s AND room_id=%s AND active=TRUE",
                               (u["id"],room_id)).fetchone()
        if u["role"]=="agent" and not allowed:
            return jsonify(error="Ce local ne vous est pas attribué."),403
        if u["role"]=="admin" and not allowed:
            # L'administrateur peut enregistrer pour lui-même uniquement si une affectation existe.
            return jsonify(error="Affectez ce local à un agent avant de saisir un suivi."),400
        room=conn.execute('SELECT room_type FROM rooms WHERE id=%s',(room_id,)).fetchone()
        typ=(room['room_type'] if room else '').lower()
        needed=['gel'] if 'circulation' in typ else ['gel','essuie_mains','papier_toilette'] if any(x in typ for x in ('chambre','sanitaire','box')) else []
        if status=='fait' and any(not data.get(k) for k in needed):return jsonify(error='Consommables à renseigner'),400
        conn.execute("INSERT INTO work_logs(user_id,room_id,status,comment,gel,essuie_mains,papier_toilette) VALUES(%s,%s,%s,%s,%s,%s,%s)",(u['id'],room_id,status,(data.get('comment') or '')[:2000],data.get('gel'),data.get('essuie_mains'),data.get('papier_toilette')))
    return jsonify(ok=True)

@app.get("/api/admin/data")
@admin_required
def admin_data():
    with db() as conn:
        sites=conn.execute("SELECT * FROM sites ORDER BY name").fetchall()
        areas=conn.execute("SELECT a.*,s.name site_name FROM areas a JOIN sites s ON s.id=a.site_id ORDER BY s.name,a.name").fetchall()
        users=conn.execute("SELECT id,username,email,matricule,nom,prenom,telephone,active,created_at FROM users WHERE role='agent' ORDER BY username").fetchall()
        rooms=conn.execute("""SELECT r.*,s.name site_name,a.name area_name FROM rooms r
          JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id ORDER BY s.name,a.name,r.code""").fetchall()
        assignments=conn.execute("""SELECT x.id,x.user_id,x.room_id,u.username,u.matricule,u.nom,u.prenom,r.code,r.name,r.batiment,r.etage,r.room_type,s.name site_name,r.area_id,a.name area_name
          FROM assignments x JOIN users u ON u.id=x.user_id JOIN rooms r ON r.id=x.room_id
          JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id WHERE x.active=TRUE ORDER BY u.username,r.code""").fetchall()
    return jsonify(sites=sites,areas=areas,agents=users,rooms=rooms,assignments=assignments)

@app.post('/api/admin/agents')
@admin_required
def add_agent():
    d=request.get_json(force=True)
    if not d.get('nom') or not d.get('prenom'):return jsonify(error='Nom et prénom obligatoires'),400
    with db() as conn:
        mat=next_matricule(conn)
        row=conn.execute("INSERT INTO users(username,email,password_hash,role,matricule,nom,prenom,telephone,must_change_password) VALUES(%s,%s,%s,'agent',%s,%s,%s,%s,TRUE) RETURNING id,username,matricule,nom,prenom",(mat,d.get('email') or None,generate_password_hash('1234567890'),mat,d['nom'],d['prenom'],d.get('telephone',''))).fetchone()
    return jsonify(agent=row,temporary_password='1234567890'),201

@app.patch("/api/admin/agents/<int:uid>")
@admin_required
def edit_agent(uid):
    d=request.get_json(force=True)
    with db() as conn:
        conn.execute("UPDATE users SET active=%s,email=%s,nom=%s,prenom=%s,telephone=%s WHERE id=%s AND role='agent'",
                     (bool(d.get("active",True)),(d.get("email") or "").strip() or None,(d.get("nom") or "").strip(),(d.get("prenom") or "").strip(),d.get("telephone", ""),uid))
        if d.get("password"):conn.execute("UPDATE users SET password_hash=%s,must_change_password=TRUE WHERE id=%s",(generate_password_hash(d["password"]),uid))
    return jsonify(ok=True)

@app.post("/api/admin/sites")
@admin_required
def add_site():
    name=(request.get_json(force=True).get("name") or "").strip()
    if not name:return jsonify(error="Nom obligatoire."),400
    try:
        with db() as conn: row=conn.execute("INSERT INTO sites(name) VALUES(%s) RETURNING *",(name,)).fetchone()
        return jsonify(site=row),201
    except psycopg.errors.UniqueViolation:return jsonify(error="Ce site existe déjà."),409

@app.post("/api/admin/areas")
@admin_required
def add_area():
    d=request.get_json(force=True)
    with db() as conn:
        row=conn.execute("INSERT INTO areas(site_id,name) VALUES(%s,%s) RETURNING *",
                         (d.get("site_id"),(d.get("name") or "").strip())).fetchone()
    return jsonify(area=row),201

@app.post("/api/admin/rooms")
@admin_required
def add_room():
    d=request.get_json(force=True)
    try:
        with db() as conn:
            row=conn.execute("""INSERT INTO rooms(site_id,area_id,code,name,room_type,batiment,etage)
              VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
              (d.get("site_id"),d.get("area_id") or None,(d.get("code") or "").strip(),
               (d.get("name") or "").strip(),(d.get("room_type") or "Chambre").strip(),d.get("batiment",""),d.get("etage", ""))).fetchone()
        return jsonify(room=row),201
    except psycopg.errors.UniqueViolation:return jsonify(error="Ce code existe déjà sur ce site."),409

@app.post("/api/admin/assignments")
@admin_required
def assign_room():
    d=request.get_json(force=True)
    with db() as conn:
        row=conn.execute("""INSERT INTO assignments(user_id,room_id) VALUES(%s,%s)
          ON CONFLICT(user_id,room_id) DO UPDATE SET active=TRUE RETURNING *""",
          (d.get("user_id"),d.get("room_id"))).fetchone()
    return jsonify(assignment=row),201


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

@app.get("/api/admin/export/assignments.csv")
@admin_required
def export_assignments():
    with db() as conn:
        rows=conn.execute("""SELECT COALESCE(u.matricule,u.username) matricule,COALESCE(u.nom,'') nom,COALESCE(u.prenom,'') prenom,
          s.name site,COALESCE(a.name,'') zone,r.code code_local,r.name nom_local
          FROM assignments x JOIN users u ON u.id=x.user_id JOIN rooms r ON r.id=x.room_id
          JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id
          WHERE x.active=TRUE ORDER BY u.username,s.name,a.name,r.code""").fetchall()
    out=io.StringIO();fields=["matricule","nom","prenom","site","zone","code_local","nom_local"]
    writer=csv.DictWriter(out,fieldnames=fields,delimiter=";");writer.writeheader();writer.writerows(rows)
    raw=io.BytesIO(("\ufeff"+out.getvalue()).encode("utf-8"));raw.seek(0)
    return send_file(raw,mimetype="text/csv",as_attachment=True,download_name="affectations_ghne.csv")

@app.post("/api/admin/import/assignments")
@admin_required
def import_assignments():
    try:fields,rows=parse_csv_upload()
    except ValueError as e:return jsonify(error=str(e)),400
    if not {"matricule","site","code_local"}.issubset(fields):return jsonify(error="Colonnes requises : matricule, site, code_local."),400
    if len(rows)>1000:return jsonify(error="Maximum 1 000 affectations par import."),400
    count=0;errors=[]
    with db() as conn:
        for line,d in enumerate(rows,2):
            u=conn.execute("SELECT id FROM users WHERE (matricule=%s OR username=%s) AND role='agent'",(d.get('matricule'),d.get('matricule'))).fetchone()
            r=conn.execute("SELECT r.id FROM rooms r JOIN sites s ON s.id=r.site_id WHERE s.name=%s AND r.code=%s",(d.get('site'),d.get('code_local'))).fetchone()
            if not u or not r:errors.append(f"Ligne {line} : agent ou local introuvable");continue
            conn.execute("INSERT INTO assignments(user_id,room_id) VALUES(%s,%s) ON CONFLICT(user_id,room_id) DO UPDATE SET active=TRUE",(u['id'],r['id']))
            count+=1
    return jsonify(imported=count,errors=errors[:50],total_errors=len(errors))

def parse_csv_upload():
    f=request.files.get("file")
    if not f or not (f.filename or "").lower().endswith(".csv"):
        raise ValueError("Sélectionnez un fichier CSV.")
    raw=f.read()
    if len(raw)>3_000_000: raise ValueError("Fichier trop volumineux (3 Mo maximum).")
    try:
        text=raw.decode("utf-8-sig")
        first=text.splitlines()[0] if text.splitlines() else ""
        delimiter=";" if first.count(";")>first.count(",") else ","
        reader=csv.DictReader(io.StringIO(text),delimiter=delimiter)
        rows=[{(k or "").strip().lower():(v or "").strip() for k,v in row.items() if k} for row in reader]
        return {(k or "").strip().lower() for k in (reader.fieldnames or [])},rows
    except (UnicodeError,csv.Error,IndexError) as e:
        raise ValueError("CSV invalide. Enregistrez le fichier en CSV UTF-8.") from e

@app.post('/api/admin/import/rooms')
@admin_required
def import_rooms():
    try:fields,rows=parse_csv_upload()
    except ValueError as e:return jsonify(error=str(e)),400
    if not {'site','etage','batiment','zone','type_local','code_local'}.issubset(fields):return jsonify(error='Colonnes : site, etage, batiment, zone, type_local, code_local'),400
    count=0;errors=[]
    with db() as conn:
        for line,d in enumerate(rows,2):
            try:
                with conn.transaction():
                    sid=conn.execute('INSERT INTO sites(name) VALUES(%s) ON CONFLICT(name) DO UPDATE SET active=TRUE RETURNING id',(d['site'],)).fetchone()['id']
                    aid=conn.execute('INSERT INTO areas(site_id,name) VALUES(%s,%s) ON CONFLICT(site_id,name) DO UPDATE SET active=TRUE RETURNING id',(sid,d['zone'] or 'Sans zone')).fetchone()['id']
                    conn.execute("""INSERT INTO rooms(site_id,area_id,code,name,room_type,batiment,etage) VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(site_id,code) DO UPDATE SET area_id=EXCLUDED.area_id,name=EXCLUDED.name,room_type=EXCLUDED.room_type,batiment=EXCLUDED.batiment,etage=EXCLUDED.etage,active=TRUE""",(sid,aid,d['code_local'],d.get('nom_local') or d['code_local'],d['type_local'],d['batiment'],d['etage']))
                count+=1
            except Exception as e:errors.append(f'Ligne {line}: {str(e)[:80]}')
    return jsonify(imported=count,errors=errors[:50],total_errors=len(errors))

@app.post('/api/admin/import/agents')
@admin_required
def import_agents():
    try:fields,rows=parse_csv_upload()
    except ValueError as e:return jsonify(error=str(e)),400
    if not {'nom','prenom','mail'}.issubset(fields):return jsonify(error='Colonnes : nom, prenom, telephone, mail'),400
    created=[];errors=[]
    with db() as conn:
        for line,d in enumerate(rows,2):
            try:
                with conn.transaction():
                    mat=next_matricule(conn)
                    conn.execute("INSERT INTO users(username,email,password_hash,role,matricule,nom,prenom,telephone,must_change_password) VALUES(%s,%s,%s,'agent',%s,%s,%s,%s,TRUE)",(mat,d['mail'],generate_password_hash('1234567890'),mat,d['nom'],d['prenom'],d.get('telephone','')))
                created.append(dict(matricule=mat,nom=d['nom'],prenom=d['prenom'],mail=d['mail'],identifiant=mat,mot_de_passe_provisoire='1234567890'))
            except Exception as e:errors.append(f'Ligne {line}: {str(e)[:80]}')
    return jsonify(imported=len(created),created=created,errors=errors[:50],total_errors=len(errors))

@app.get("/api/admin/export/agents.csv")
@admin_required
def export_agents():
    with db() as conn:
        rows=conn.execute("SELECT COALESCE(matricule,username) matricule,COALESCE(nom,'') nom,COALESCE(prenom,'') prenom,COALESCE(email,'') mail,active FROM users WHERE role='agent' ORDER BY nom,prenom,username").fetchall()
    out=io.StringIO();w=csv.DictWriter(out,fieldnames=["matricule","nom","prenom","mail","active"],delimiter=";");w.writeheader()
    for row in rows:w.writerow(row)
    raw=io.BytesIO(("\\ufeff"+out.getvalue()).encode("utf-8"));raw.seek(0)
    return send_file(raw,mimetype="text/csv",as_attachment=True,download_name="agents_ghne.csv")

@app.get("/api/admin/export/rooms.csv")
@admin_required
def export_rooms():
    with db() as conn:
        rows=conn.execute("""SELECT s.name site,COALESCE(a.name,'') secteur,r.code,r.name nom,r.room_type type
          FROM rooms r JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id ORDER BY s.name,a.name,r.code""").fetchall()
    out=io.StringIO(); w=csv.DictWriter(out,fieldnames=["site","secteur","code","nom","type"]);w.writeheader()
    for r in rows:w.writerow(r)
    raw=io.BytesIO(("\ufeff"+out.getvalue()).encode("utf-8"));raw.seek(0)
    return send_file(raw,mimetype="text/csv",as_attachment=True,download_name="locaux.csv")

@app.get("/api/admin/history")
@admin_required
def history():
    with db() as conn:
        rows=conn.execute("""SELECT w.work_date,w.status,w.comment,w.updated_at,u.username,r.code,r.name,s.name site_name
          FROM work_logs w JOIN users u ON u.id=w.user_id JOIN rooms r ON r.id=w.room_id
          JOIN sites s ON s.id=r.site_id ORDER BY w.updated_at DESC LIMIT 1000""").fetchall()
    return jsonify(rows=rows)

@app.get("/health")
def health(): return {"status":"ok"}

with app.app_context():
    if DATABASE_URL:
        init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT","5000")))
