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
        conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS telephone TEXT")
        conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE")
        conn.execute("ALTER TABLE rooms ADD COLUMN IF NOT EXISTS building TEXT NOT NULL DEFAULT ''")
        conn.execute("ALTER TABLE rooms ADD COLUMN IF NOT EXISTS floor TEXT NOT NULL DEFAULT ''")
        conn.execute("ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS gel_status TEXT NOT NULL DEFAULT ''")
        conn.execute("ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS essuie_status TEXT NOT NULL DEFAULT ''")
        conn.execute("ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS papier_status TEXT NOT NULL DEFAULT ''")
        conn.execute("ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS gel_reason TEXT NOT NULL DEFAULT ''")
        conn.execute("ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS essuie_reason TEXT NOT NULL DEFAULT ''")
        conn.execute("ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS papier_reason TEXT NOT NULL DEFAULT ''")
        conn.execute("ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS building_snapshot TEXT NOT NULL DEFAULT ''")
        conn.execute("ALTER TABLE work_logs ADD COLUMN IF NOT EXISTS floor_snapshot TEXT NOT NULL DEFAULT ''")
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
        return conn.execute("SELECT id,username,email,role,active,matricule,nom,prenom,telephone,must_change_password FROM users WHERE id=%s", (uid,)).fetchone()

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
    return jsonify(ok=True, user={"id":u["id"],"username":u["username"],"role":u["role"],"must_change_password":bool(u.get("must_change_password",False))})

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
        conn.execute("UPDATE users SET password_hash=%s WHERE id=%s",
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
            logs = conn.execute("""WITH latest AS (SELECT DISTINCT ON (user_id,room_id) status FROM work_logs WHERE work_date=CURRENT_DATE ORDER BY user_id,room_id,updated_at DESC) SELECT status,COUNT(*) n FROM latest GROUP BY status""").fetchall()
            return jsonify(role="admin", rooms=rooms, agents=agents, today=logs)
        rows = conn.execute("""
          SELECT r.id,r.code,r.name,r.room_type,r.building,r.floor,s.name site,a.name area,
            (SELECT status FROM work_logs w WHERE w.room_id=r.id AND w.user_id=%s AND w.work_date=CURRENT_DATE ORDER BY updated_at DESC LIMIT 1) status
          FROM assignments x JOIN rooms r ON r.id=x.room_id JOIN sites s ON s.id=r.site_id
          LEFT JOIN areas a ON a.id=r.area_id
          WHERE x.user_id=%s AND x.active=TRUE AND r.active=TRUE
            AND NOT EXISTS (SELECT 1 FROM work_logs done WHERE done.room_id=r.id AND done.user_id=%s AND done.work_date=CURRENT_DATE AND done.status='fait')
            ORDER BY s.name,r.building,r.floor,a.name,r.code
        """, (u["id"],u["id"],u["id"])).fetchall()
        today=conn.execute("SELECT status,COUNT(*) n FROM work_logs WHERE user_id=%s AND work_date=CURRENT_DATE GROUP BY status",(u["id"],)).fetchall()
        activity=conn.execute("""SELECT w.status,w.comment,w.updated_at,r.code,r.name,r.room_type,s.name site,a.name zone
          FROM work_logs w JOIN rooms r ON r.id=w.room_id JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id
          WHERE w.user_id=%s AND w.work_date=CURRENT_DATE ORDER BY w.updated_at DESC""",(u["id"],)).fetchall()
        return jsonify(role="agent", rooms=rows, today=today, activity=activity)

@app.post("/api/work")
@login_required
def save_work():
    u=current_user(); data=request.get_json(force=True)
    room_id=data.get("room_id"); status=data.get("status")
    if status not in ("fait","non_fait","anomalie"): return jsonify(error="Statut invalide."),400
    comment=(data.get("comment") or "").strip()[:2000]
    fields={k:(data.get(k) or "").strip()[:500] for k in ("gel_status","essuie_status","papier_status","gel_reason","essuie_reason","papier_reason")}
    with db() as conn:
        allowed=conn.execute("SELECT 1 FROM assignments WHERE user_id=%s AND room_id=%s AND active=TRUE",(u["id"],room_id)).fetchone()
        if not allowed:return jsonify(error="Ce local ne vous est pas attribué."),403
        room=conn.execute("SELECT building,floor FROM rooms WHERE id=%s",(room_id,)).fetchone()
        conn.execute("""INSERT INTO work_logs(user_id,room_id,status,comment,gel_status,essuie_status,papier_status,gel_reason,essuie_reason,papier_reason,building_snapshot,floor_snapshot)
          VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
          (u["id"],room_id,status,comment,fields["gel_status"],fields["essuie_status"],fields["papier_status"],fields["gel_reason"],fields["essuie_reason"],fields["papier_reason"],room["building"],room["floor"]))
    return jsonify(ok=True)

@app.get("/api/admin/data")
@admin_required
def admin_data():
    with db() as conn:
        sites=conn.execute("SELECT * FROM sites WHERE active=TRUE ORDER BY name").fetchall()
        areas=conn.execute("SELECT a.*,s.name site_name FROM areas a JOIN sites s ON s.id=a.site_id WHERE a.active=TRUE AND s.active=TRUE ORDER BY s.name,a.name").fetchall()
        users=conn.execute("SELECT id,username,email,matricule,nom,prenom,telephone,active,created_at FROM users WHERE role='agent' ORDER BY username").fetchall()
        rooms=conn.execute("""SELECT r.*,s.name site_name,a.name area_name FROM rooms r
          JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id WHERE r.active=TRUE AND s.active=TRUE ORDER BY s.name,a.name,r.code""").fetchall()
        assignments=conn.execute("""SELECT x.id,x.user_id,x.room_id,u.username,u.matricule,u.nom,u.prenom,r.code,r.name,r.building,r.floor,r.room_type,s.name site_name,r.area_id,a.name area_name
          FROM assignments x JOIN users u ON u.id=x.user_id JOIN rooms r ON r.id=x.room_id
          JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id WHERE x.active=TRUE ORDER BY u.username,r.code""").fetchall()
    return jsonify(sites=sites,areas=areas,agents=users,rooms=rooms,assignments=assignments)

@app.post("/api/admin/agents")
@admin_required
def add_agent():
    d=request.get_json(force=True)
    nom=(d.get("nom") or "").strip();prenom=(d.get("prenom") or "").strip()
    if not nom or not prenom:return jsonify(error="Nom et prénom obligatoires."),400
    password=d.get("password") or "1234567890"
    with db() as conn:
        last=conn.execute("SELECT COALESCE(MAX(CAST(SUBSTRING(matricule FROM 2) AS INTEGER)),0) n FROM users WHERE matricule ~ '^A[0-9]+$'").fetchone()["n"]
        matricule=f"A{last+1:03d}"
        try:
            row=conn.execute("""INSERT INTO users(username,email,password_hash,role,matricule,nom,prenom,telephone,must_change_password)
              VALUES(%s,%s,%s,'agent',%s,%s,%s,%s,TRUE) RETURNING id,username,email,matricule,nom,prenom""",
              (matricule,(d.get("email") or "").strip() or None,generate_password_hash(password),matricule,nom,prenom,(d.get("telephone") or "").strip())).fetchone()
        except psycopg.errors.UniqueViolation:return jsonify(error="Cette adresse e-mail existe déjà."),409
    return jsonify(agent=row,temporary_password=password),201

@app.patch("/api/admin/agents/<int:uid>")
@admin_required
def edit_agent(uid):
    d=request.get_json(force=True)
    with db() as conn:
        conn.execute("UPDATE users SET active=%s,email=%s,nom=%s,prenom=%s,telephone=%s WHERE id=%s AND role='agent'",
                     (bool(d.get("active",True)),(d.get("email") or "").strip() or None,(d.get("nom") or "").strip(),(d.get("prenom") or "").strip(),(d.get("telephone") or "").strip(),uid))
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
            row=conn.execute("""INSERT INTO rooms(site_id,area_id,code,name,room_type,building,floor)
              VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
              (d.get("site_id"),d.get("area_id") or None,(d.get("code") or "").strip(),
               (d.get("name") or "").strip(),(d.get("room_type") or "Chambre").strip(),(d.get("building") or "").strip(),(d.get("floor") or "").strip())).fetchone()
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
          s.name site,r.building batiment,r.floor etage,COALESCE(a.name,'') zone,r.room_type type_local,r.code code_local,r.name nom_local
          FROM assignments x JOIN users u ON u.id=x.user_id JOIN rooms r ON r.id=x.room_id
          JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id
          WHERE x.active=TRUE ORDER BY u.username,s.name,a.name,r.code""").fetchall()
    out=io.StringIO();fields=["matricule","nom","prenom","site","batiment","etage","zone","type_local","code_local","nom_local"]
    writer=csv.DictWriter(out,fieldnames=fields,delimiter=";");writer.writeheader();writer.writerows(rows)
    raw=io.BytesIO(("\ufeff"+out.getvalue()).encode("utf-8"));raw.seek(0)
    return send_file(raw,mimetype="text/csv",as_attachment=True,download_name="affectations_ghne.csv")

@app.post("/api/admin/import/assignments")
@admin_required
def import_assignments():
    try:fields,rows=parse_csv_upload()
    except ValueError as e:return jsonify(error=str(e)),400
    if not {"matricule","site","code_local"}.issubset(fields):return jsonify(error="Colonnes requises : matricule, nom, prenom, site, batiment, etage, zone, type_local, code_local."),400
    if len(rows)>1000:return jsonify(error="Maximum 1 000 affectations par import."),400
    count=0;errors=[]
    with db() as conn:
        for line,d in enumerate(rows,2):
            u=conn.execute("SELECT id FROM users WHERE (matricule=%s OR username=%s) AND role='agent'",(d.get('matricule'),d.get('matricule'))).fetchone()
            r=conn.execute("""SELECT r.id FROM rooms r JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id
              WHERE s.name=%s AND r.code=%s AND (%s='' OR r.building=%s) AND (%s='' OR r.floor=%s) AND (%s='' OR a.name=%s) AND (%s='' OR r.room_type=%s)""",
              (d.get('site'),d.get('code_local'),d.get('batiment',''),d.get('batiment',''),d.get('etage',''),d.get('etage',''),d.get('zone',''),d.get('zone',''),d.get('type_local',''),d.get('type_local',''))).fetchone()
            if not u or not r:errors.append(f"Ligne {line} : agent ou local introuvable (vérifiez le Code local et ses caractéristiques)");continue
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

@app.post("/api/admin/import/rooms")
@admin_required
def import_rooms():
    try: fields,rows=parse_csv_upload()
    except ValueError as e: return jsonify(error=str(e)),400
    if not {"site","code_local","nom"}.issubset(fields) and not {"site","code","nom"}.issubset(fields):
        return jsonify(error="Colonnes attendues : site, code_local, nom, batiment, etage, zone, type_local."),400
    count=0;errors=[]
    with db() as conn:
        for line,d in enumerate(rows,2):
            code=d.get("code_local") or d.get("code")
            if not all((d.get("site"),code,d.get("nom"))):
                errors.append(f"Ligne {line} : site, code_local ou nom manquant");continue
            try:
                with conn.transaction():
                    site=conn.execute("INSERT INTO sites(name) VALUES(%s) ON CONFLICT(name) DO UPDATE SET name=EXCLUDED.name RETURNING id",(d["site"],)).fetchone()["id"]
                    area=None
                    zone_name=d.get("zone") or d.get("secteur") or ""
                    if zone_name:
                        area=conn.execute("INSERT INTO areas(site_id,name) VALUES(%s,%s) ON CONFLICT(site_id,name) DO UPDATE SET name=EXCLUDED.name RETURNING id",(site,zone_name)).fetchone()["id"]
                    conn.execute("""INSERT INTO rooms(site_id,area_id,code,name,room_type,building,floor) VALUES(%s,%s,%s,%s,%s,%s,%s)
                        ON CONFLICT(site_id,code) DO UPDATE SET area_id=EXCLUDED.area_id,name=EXCLUDED.name,room_type=EXCLUDED.room_type,building=EXCLUDED.building,floor=EXCLUDED.floor""",
                        (site,area,code,d["nom"],d.get("type_local") or d.get("type") or "Local",d.get("batiment") or d.get("bâtiment") or "",d.get("etage") or d.get("étage") or ""))
                count+=1
            except Exception as e: errors.append(f"Ligne {line} : {str(e)[:130]}")
    return jsonify(imported=count,errors=errors[:50],total_errors=len(errors))

@app.post("/api/admin/import/agents")
@admin_required
def import_agents():
    try: fields,rows=parse_csv_upload()
    except ValueError as e: return jsonify(error=str(e)),400
    if not {"matricule","nom","prenom","mail"}.issubset(fields):
        return jsonify(error="Colonnes attendues : matricule, nom, prenom, mail."),400
    if len(rows)>1000:return jsonify(error="Maximum 1 000 agents par import."),400
    created=[];errors=[];seen=set()
    with db() as conn:
        for line,d in enumerate(rows,2):
            mat,nom,prenom,mail=(d.get(k,"") for k in ("matricule","nom","prenom","mail"))
            if not all((mat,nom,prenom,mail)) or not re.fullmatch(r"[^\\s@]+@[^\\s@]+\\.[^\\s@]+",mail):
                errors.append(f"Ligne {line} : données manquantes ou e-mail invalide");continue
            if mat in seen:errors.append(f"Ligne {line} : matricule répété");continue
            seen.add(mat)
            password=secrets.token_urlsafe(18)
            try:
                with conn.transaction():
                    conn.execute("""INSERT INTO users(username,email,password_hash,role,matricule,nom,prenom)
                        VALUES(%s,%s,%s,'agent',%s,%s,%s)""",
                        (mat,mail,generate_password_hash(password),mat,nom,prenom))
                created.append(dict(matricule=mat,nom=nom,prenom=prenom,mail=mail,identifiant=mat,mot_de_passe_provisoire=password))
            except psycopg.errors.UniqueViolation:
                errors.append(f"Ligne {line} : matricule ou e-mail déjà enregistré")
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
        rows=conn.execute("""SELECT s.name site,r.building batiment,r.floor etage,COALESCE(a.name,'') zone,r.room_type type_local,r.code code_local,r.name nom
          FROM rooms r JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id WHERE r.active=TRUE ORDER BY s.name,r.building,r.floor,a.name,r.code""").fetchall()
    out=io.StringIO(); w=csv.DictWriter(out,fieldnames=["site","batiment","etage","zone","type_local","code_local","nom"]);w.writeheader()
    for r in rows:w.writerow(r)
    raw=io.BytesIO(("\ufeff"+out.getvalue()).encode("utf-8"));raw.seek(0)
    return send_file(raw,mimetype="text/csv",as_attachment=True,download_name="locaux.csv")

@app.get("/api/history")
@login_required
def agent_history():
    u=current_user()
    with db() as conn:
        rows=conn.execute("""SELECT w.id,w.work_date,w.status,w.comment,w.updated_at,u.username,u.matricule,u.nom,u.prenom,r.code,r.name,r.room_type,s.name site_name,r.building,COALESCE(NULLIF(w.floor_snapshot,''),r.floor) floor,a.name zone,w.gel_status,w.essuie_status,w.papier_status,w.gel_reason,w.essuie_reason,w.papier_reason
          FROM work_logs w JOIN users u ON u.id=w.user_id JOIN rooms r ON r.id=w.room_id JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id
          WHERE w.user_id=%s AND (%s='' OR concat_ws(' ',w.work_date::text,u.matricule,u.nom,u.prenom,r.code,r.name,r.room_type,s.name,r.building,r.floor,a.name,w.status,w.comment) ILIKE %s)
          ORDER BY w.updated_at DESC LIMIT 3000""",(u["id"],(request.args.get("q") or "").strip(),f"%{(request.args.get('q') or '').strip()}%")).fetchall()
    return jsonify(rows=rows)

@app.get("/api/admin/history")
@admin_required
def history():
    q=(request.args.get("q") or "").strip()
    with db() as conn:
        rows=conn.execute("""SELECT w.id,w.work_date,w.status,w.comment,w.updated_at,u.username,u.matricule,u.nom,u.prenom,
          r.code,r.name,r.room_type,s.name site_name,r.building,COALESCE(NULLIF(w.floor_snapshot,''),r.floor) floor,
          a.name zone,w.gel_status,w.essuie_status,w.papier_status,w.gel_reason,w.essuie_reason,w.papier_reason
          FROM work_logs w JOIN users u ON u.id=w.user_id JOIN rooms r ON r.id=w.room_id JOIN sites s ON s.id=r.site_id
          LEFT JOIN areas a ON a.id=r.area_id
          WHERE (%s='' OR concat_ws(' ',w.work_date::text,u.username,u.matricule,u.nom,u.prenom,r.code,r.name,r.room_type,s.name,r.building,r.floor,a.name,w.status,w.comment) ILIKE %s)
          ORDER BY w.updated_at DESC LIMIT 5000""",(q,f"%{q}%")).fetchall()
    return jsonify(rows=rows)

# --- Outils d'administration complémentaires ---
@app.post("/api/admin/agents/import-v2")
@admin_required
def import_agents_v2():
    try: fields,rows=parse_csv_upload()
    except ValueError as e:return jsonify(error=str(e)),400
    if not {"nom","prenom"}.issubset(fields):return jsonify(error="Colonnes requises : nom, prenom. Facultatives : telephone, mail."),400
    created=[];errors=[]
    with db() as conn:
        for line,d in enumerate(rows,2):
            nom=d.get("nom","");prenom=d.get("prenom","");mail=d.get("mail") or d.get("email") or "";phone=d.get("telephone") or d.get("tel") or ""
            if not nom or not prenom:errors.append(f"Ligne {line} : nom ou prénom manquant");continue
            password="1234567890"
            try:
                last=conn.execute("SELECT COALESCE(MAX(CAST(SUBSTRING(matricule FROM 2) AS INTEGER)),0) n FROM users WHERE matricule ~ '^A[0-9]+$'").fetchone()["n"]
                matricule=f"A{last+1:03d}"
                row=conn.execute("""INSERT INTO users(username,email,password_hash,role,matricule,nom,prenom,telephone,must_change_password)
                  VALUES(%s,%s,%s,'agent',%s,%s,%s,%s,TRUE) RETURNING id,matricule""",(matricule,mail or None,generate_password_hash(password),matricule,nom,prenom,phone)).fetchone()
                created.append(dict(matricule=row["matricule"],nom=nom,prenom=prenom,telephone=phone,mail=mail,mot_de_passe_provisoire=password))
            except psycopg.errors.UniqueViolation:errors.append(f"Ligne {line} : adresse mail déjà utilisée")
    return jsonify(imported=len(created),created=created,errors=errors[:50],total_errors=len(errors))

@app.post("/api/admin/agents/<int:uid>/reset-password")
@admin_required
def admin_reset_agent_password(uid):
    password="1234567890"
    with db() as conn:cur=conn.execute("UPDATE users SET password_hash=%s,must_change_password=TRUE WHERE id=%s AND role='agent' RETURNING id",(generate_password_hash(password),uid)).fetchone()
    if not cur:return jsonify(error="Agent introuvable."),404
    return jsonify(ok=True,temporary_password=password)

@app.delete("/api/admin/sites/<int:sid>")
@admin_required
def delete_site(sid):
    with db() as conn:
        cur=conn.execute("UPDATE sites SET active=FALSE WHERE id=%s RETURNING id",(sid,)).fetchone()
        conn.execute("UPDATE rooms SET active=FALSE WHERE site_id=%s",(sid,))
        conn.execute("UPDATE assignments SET active=FALSE WHERE room_id IN (SELECT id FROM rooms WHERE site_id=%s)",(sid,))
    if not cur:return jsonify(error="Site introuvable."),404
    return jsonify(ok=True)

@app.delete("/api/admin/areas/<int:aid>")
@admin_required
def delete_area(aid):
    with db() as conn:cur=conn.execute("DELETE FROM areas WHERE id=%s RETURNING id",(aid,)).fetchone()
    if not cur:return jsonify(error="Zone introuvable."),404
    return jsonify(ok=True)

@app.delete("/api/admin/rooms/<int:rid>")
@admin_required
def delete_room(rid):
    with db() as conn:
        cur=conn.execute("UPDATE rooms SET active=FALSE WHERE id=%s RETURNING id",(rid,)).fetchone()
        conn.execute("UPDATE assignments SET active=FALSE WHERE room_id=%s",(rid,))
    if not cur:return jsonify(error="Local introuvable."),404
    return jsonify(ok=True)

@app.get("/api/admin/stats")
@admin_required
def admin_stats():
    with db() as conn:
        totals=conn.execute("""WITH latest AS (SELECT DISTINCT ON (user_id,room_id) status FROM work_logs WHERE work_date=CURRENT_DATE ORDER BY user_id,room_id,updated_at DESC) SELECT status,COUNT(*) n FROM latest GROUP BY status""").fetchall()
        chambers=conn.execute("""WITH latest AS (SELECT DISTINCT ON (w.user_id,w.room_id) w.status,r.room_type FROM work_logs w JOIN rooms r ON r.id=w.room_id WHERE w.work_date=CURRENT_DATE ORDER BY w.user_id,w.room_id,w.updated_at DESC) SELECT status,COUNT(*) n FROM latest WHERE upper(room_type) LIKE '%CHAMBRE%' GROUP BY status""").fetchall()
        by_agent=conn.execute("""WITH latest AS (SELECT DISTINCT ON (user_id,room_id) user_id,room_id,status FROM work_logs WHERE work_date=CURRENT_DATE ORDER BY user_id,room_id,updated_at DESC) SELECT COALESCE(u.matricule,u.username) matricule,u.nom,u.prenom,l.status,COUNT(*) n FROM latest l JOIN users u ON u.id=l.user_id GROUP BY u.id,l.status ORDER BY u.nom,u.prenom""").fetchall()
        by_site=conn.execute("""WITH latest AS (SELECT DISTINCT ON (user_id,room_id) user_id,room_id,status FROM work_logs WHERE work_date=CURRENT_DATE ORDER BY user_id,room_id,updated_at DESC) SELECT s.name site,l.status,COUNT(*) n FROM latest l JOIN rooms r ON r.id=l.room_id JOIN sites s ON s.id=r.site_id GROUP BY s.name,l.status ORDER BY s.name""").fetchall()
    return jsonify(totals=totals,chambers=chambers,by_agent=by_agent,by_site=by_site)

@app.get("/api/admin/export/history.csv")
@admin_required
def export_history():
    with db() as conn:
        rows=conn.execute("""SELECT w.updated_at date_validation,COALESCE(u.matricule,u.username) matricule,s.name site,r.building batiment,COALESCE(NULLIF(w.floor_snapshot,''),r.floor) etage,a.name zone,r.room_type type_local,r.code code_local,r.name nom_local,w.status statut,w.gel_status gel_hydroalcoolique,w.essuie_status essuie_mains,w.papier_status papier_toilette,w.comment observation,w.gel_reason,w.essuie_reason,w.papier_reason FROM work_logs w JOIN users u ON u.id=w.user_id JOIN rooms r ON r.id=w.room_id JOIN sites s ON s.id=r.site_id LEFT JOIN areas a ON a.id=r.area_id ORDER BY w.updated_at DESC""").fetchall()
    out=io.StringIO();fields=list(rows[0].keys()) if rows else ["date_validation","matricule","site","batiment","etage","zone","type_local","statut","gel_hydroalcoolique","essuie_mains","papier_toilette","observation"]
    w=csv.DictWriter(out,fieldnames=fields,delimiter=";");w.writeheader();w.writerows(rows)
    raw=io.BytesIO(("\ufeff"+out.getvalue()).encode("utf-8"));raw.seek(0)
    return send_file(raw,mimetype="text/csv",as_attachment=True,download_name="historique_interventions.csv")

@app.post("/api/change-password")
@login_required
def change_password():
    d=request.get_json(force=True);password=d.get("password","")
    if len(password)<10:return jsonify(error="Le mot de passe doit contenir au moins 10 caractères."),400
    with db() as conn:conn.execute("UPDATE users SET password_hash=%s,must_change_password=FALSE WHERE id=%s",(generate_password_hash(password),session["uid"]))
    return jsonify(ok=True)

@app.get("/modele_import_agents.csv")
@admin_required
def template_agents():
    raw=io.BytesIO("\ufeffnom;prenom;telephone;mail\nDupont;Marie;0600000000;marie@example.fr\n".encode("utf-8"));raw.seek(0)
    return send_file(raw,mimetype="text/csv",as_attachment=True,download_name="modele_import_agents.csv")

@app.get("/modele_import_locaux.csv")
@admin_required
def template_rooms():
    raw=io.BytesIO("\ufeffsite;code_local;nom;batiment;etage;zone;type_local\nSite Orsay;CH101;Chambre 101;Bâtiment A;1er;Unité 1;CHAMBRES\n".encode("utf-8"));raw.seek(0)
    return send_file(raw,mimetype="text/csv",as_attachment=True,download_name="modele_import_locaux.csv")

@app.get("/modele_import_affectations.csv")
@admin_required
def template_assignments():
    raw=io.BytesIO("\ufeffmatricule;nom;prenom;site;batiment;etage;zone;type_local;code_local\nA001;Dupont;Marie;Site Orsay;Bâtiment A;1er;Zone 1;CHAMBRES;CH101\n".encode("utf-8"));raw.seek(0)
    return send_file(raw,mimetype="text/csv",as_attachment=True,download_name="modele_import_affectations.csv")

@app.get("/health")
def health(): return {"status":"ok"}

with app.app_context():
    if DATABASE_URL:
        init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT","5000")))
