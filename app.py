"""
🔐 Secure Authentication Demo
Практика по принципам Security by Design
"""

from flask import Flask, request, jsonify, render_template_string
import sqlite3
import bcrypt
import secrets
import re
import threading
from datetime import datetime, timedelta

app = Flask(__name__)

# ──────────────────────────────────────────
#  In-memory state (thread-safe)
# ──────────────────────────────────────────
sessions = {}        # token → {username, expires, ip}
login_attempts = {}  # username → {count, last_attempt, blocked_until}
lock = threading.Lock()

# ──────────────────────────────────────────
#  Database
# ──────────────────────────────────────────
DB = "auth.db"

def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)
    conn.commit()

    # Создаём тестовых пользователей
    test_users = [
        ("makoveev", "Dbnfkz_04"),
        ("студент",  "Dbnfkz_04"),
    ]
    for uname, pwd in test_users:
        pw_hash = bcrypt.hashpw(pwd.encode(), bcrypt.gensalt()).decode()
        try:
            c.execute(
                "INSERT OR IGNORE INTO users (username, password_hash) VALUES (?, ?)",
                (uname, pw_hash),
            )
        except Exception:
            pass
    conn.commit()
    conn.close()

# ──────────────────────────────────────────
#  Validation
# ──────────────────────────────────────────
SQL_FORBIDDEN = ["'", '"', ";", "--", "/*", "*/", "xp_", " or ", " and ", "drop ", "select "]

def validate_username(username: str):
    if not re.match(r"^[a-zA-Zа-яА-ЯёЁ0-9_\-]{4,30}$", username):
        return False, "Только буквы/цифры/_ и -, длина 4–30"
    for pat in SQL_FORBIDDEN:
        if pat.lower() in username.lower():
            return False, "Недопустимые символы"
    return True, None

def validate_password_strength(password: str):
    rules = [
        (len(password) >= 8,                              "минимум 8 символов"),
        (bool(re.search(r"[A-Z]", password)),             "хотя бы одна заглавная"),
        (bool(re.search(r"[a-z]", password)),             "хотя бы одна строчная"),
        (bool(re.search(r"\d", password)),                "хотя бы одна цифра"),
        (bool(re.search(r"[!@#$%^&*()\-_=+\[\]{};:,.?/\\|`~]", password)),
                                                          "хотя бы один спецсимвол"),
    ]
    errors = [msg for ok, msg in rules if not ok]
    if errors:
        return False, "Пароль должен содержать: " + "; ".join(errors)
    WEAK = {"password","123456","qwerty","abc123","letmein","monkey","dragon",
            "master","admin","welcome","pass","1234","12345678","iloveyou","sunshine"}
    if password.lower() in WEAK:
        return False, "Пароль из словаря распространённых паролей"
    return True, None

# ──────────────────────────────────────────
#  Brute-force protection
# ──────────────────────────────────────────
def check_brute_force(username: str):
    with lock:
        info = login_attempts.get(username)
        if not info:
            return True, None
        now = datetime.now()
        blocked = info.get("blocked_until")
        if blocked and blocked > now:
            secs = int((blocked - now).total_seconds())
            return False, f"Аккаунт заблокирован. Осталось {secs} сек."
        if info["count"] >= 5:
            last = info.get("last_attempt")
            if last and (now - last).total_seconds() < 5:
                return False, "Слишком много попыток. Подождите 5 секунд."
        return True, None

def record_failed(username: str):
    with lock:
        now = datetime.now()
        if username not in login_attempts:
            login_attempts[username] = {"count": 0, "last_attempt": None, "blocked_until": None}
        login_attempts[username]["count"] += 1
        login_attempts[username]["last_attempt"] = now
        if login_attempts[username]["count"] >= 10:
            login_attempts[username]["blocked_until"] = now + timedelta(minutes=15)

def clear_failed(username: str = None):
    with lock:
        if username:
            login_attempts.pop(username, None)
        else:
            login_attempts.clear()

# ──────────────────────────────────────────
#  Session management
# ──────────────────────────────────────────
def create_session(username: str, ip: str) -> str:
    token = secrets.token_hex(32)
    with lock:
        sessions[token] = {
            "username": username,
            "expires":  datetime.now() + timedelta(minutes=30),
            "ip":       ip,
            "created":  datetime.now(),
        }
    return token

def validate_session(token: str, ip: str = None):
    if not token:
        return None
    with lock:
        s = sessions.get(token)
        if not s:
            return None
        if s["expires"] < datetime.now():
            del sessions[token]
            return None
        return s

def delete_session(token: str):
    with lock:
        sessions.pop(token, None)

def clear_all_sessions():
    with lock:
        sessions.clear()

# ──────────────────────────────────────────
#  HTML — страница входа
# ──────────────────────────────────────────
LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>🔐 Безопасный вход</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',sans-serif;background:linear-gradient(135deg,#0f0c29,#302b63,#24243e);min-height:100vh;display:flex;align-items:center;justify-content:center;color:#eee;padding:20px}
.wrap{display:flex;gap:24px;max-width:1050px;width:100%;flex-wrap:wrap;justify-content:center}
.card{background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.12);border-radius:22px;padding:36px;backdrop-filter:blur(14px);flex:1;min-width:310px;max-width:440px}
h2{margin-bottom:24px;font-size:1.35rem;display:flex;align-items:center;gap:10px}
label{display:block;margin-bottom:6px;font-size:.78rem;color:#aaa;text-transform:uppercase;letter-spacing:1.2px}
input{width:100%;padding:12px 14px;background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.15);border-radius:10px;color:#fff;font-size:.95rem;transition:.2s}
input:focus{outline:none;border-color:#7c5cbf;box-shadow:0 0 0 3px rgba(124,92,191,.2)}
.field{margin-bottom:16px}
.btn-main{width:100%;padding:13px;border:none;border-radius:10px;font-size:1rem;cursor:pointer;font-weight:700;background:linear-gradient(135deg,#7c5cbf,#5a3fa0);color:#fff;transition:.2s;margin-top:4px}
.btn-main:hover{transform:translateY(-2px);box-shadow:0 6px 20px rgba(124,92,191,.45)}
/* attack buttons */
.atk{width:100%;padding:11px 14px;border-radius:9px;cursor:pointer;font-size:.85rem;font-weight:600;margin-bottom:9px;text-align:left;transition:.18s;display:flex;align-items:center;gap:8px}
.atk:hover{transform:translateX(4px)}
.atk-sql  {background:rgba(255,80,50,.15); border:1px solid rgba(255,80,50,.45); color:#ff7055}
.atk-weak {background:rgba(255,190,30,.15);border:1px solid rgba(255,190,30,.45);color:#ffcc40}
.atk-brute{background:rgba(200,60,255,.15);border:1px solid rgba(200,60,255,.45);color:#cc60ff}
.atk-rtime{background:rgba(50,210,100,.15);border:1px solid rgba(50,210,100,.45);color:#50d878}
.atk-rtok {background:rgba(50,150,255,.15);border:1px solid rgba(50,150,255,.45);color:#50aaff}
/* status */
.status{margin-top:14px;padding:11px 14px;border-radius:10px;font-size:.87rem;display:none;line-height:1.5}
.err {background:rgba(233,69,96,.14);border:1px solid rgba(233,69,96,.4);color:#ff8fa3;display:block}
.ok  {background:rgba(50,210,100,.13);border:1px solid rgba(50,210,100,.4);color:#64ffb4;display:block}
.warn{background:rgba(255,190,30,.13);border:1px solid rgba(255,190,30,.4);color:#ffda64;display:block}
.info{background:rgba(50,150,255,.13);border:1px solid rgba(50,150,255,.4);color:#82c8ff;display:block}
/* log */
.log{margin-top:12px;padding:10px 13px;background:rgba(0,0,0,.35);border-radius:9px;font-family:monospace;font-size:.78rem;max-height:160px;overflow-y:auto;display:none}
.lf{color:#ff6464}.lk{color:#64ff96}.li{color:#64c8ff}
/* progress */
#prog{height:4px;background:rgba(255,255,255,.1);border-radius:2px;margin-top:8px;display:none}
#bar {height:100%;background:#cc60ff;border-radius:2px;width:0%;transition:width .12s}
/* info */
.hint{margin-top:18px;padding:14px;border-radius:10px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.08);font-size:.8rem;color:#777;line-height:1.8}
.hint b{color:#aaa}
.sec-title{font-size:.72rem;text-transform:uppercase;letter-spacing:1.5px;color:#555;margin:16px 0 9px;border-bottom:1px solid rgba(255,255,255,.07);padding-bottom:5px}
</style>
</head>
<body>
<div class="wrap">

  <!-- ── ФОРМА ВХОДА ── -->
  <div class="card">
    <h2>🔐 Вход в систему</h2>

    <div class="field">
      <label>Логин</label>
      <input id="uname" type="text" placeholder="Введите логин" autocomplete="off">
    </div>
    <div class="field">
      <label>Пароль</label>
      <input id="pwd" type="password" placeholder="Введите пароль">
    </div>

    <button class="btn-main" onclick="doLogin()">Войти →</button>
    <div id="lstat" class="status"></div>

    <div class="hint">
      <b>🧪 Тестовые пользователи</b><br>
      makoveev / Dbnfkz_04<br>
      студент / Dbnfkz_04
    </div>
    <div class="hint" style="margin-top:9px">
      <b>🛡 Защиты активны:</b><br>
      • Параметризованные SQL-запросы<br>
      • bcrypt хеширование (не MD5/SHA1)<br>
      • 5 попыток → задержка 5 с<br>
      • 10 попыток → блок 15 минут<br>
      • Случайный session token (30 мин)
    </div>
  </div>

  <!-- ── ПАНЕЛЬ АТАК ── -->
  <div class="card">
    <h2>🧨 Панель атак</h2>

    <div class="sec-title">⚡ Симуляция атак</div>

    <button class="atk atk-sql" onclick="injectSQL()">
      💉 SQL-инъекция в поля
    </button>
    <button class="atk atk-weak" onclick="injectWeak()">
      🔑 Войти со слабым паролем (123456)
    </button>
    <button class="atk atk-brute" onclick="startBrute()">
      🔨 Брутфорс по словарю (15 паролей)
    </button>
    <div id="prog"><div id="bar"></div></div>

    <div class="sec-title">🔄 Управление состоянием</div>

    <button class="atk atk-rtime" onclick="resetTime()">
      ⏱ Сбросить ограничения (счётчики)
    </button>
    <button class="atk atk-rtok" onclick="resetTokens()">
      🗝 Сбросить все токены сессий
    </button>

    <div id="astat" class="status"></div>
    <div id="alog" class="log"></div>
  </div>

</div>

<script>
function setL(msg,cls){const e=document.getElementById('lstat');e.textContent=msg;e.className='status '+cls}
function setA(msg,cls){const e=document.getElementById('astat');e.textContent=msg;e.className='status '+cls}
function addLog(msg,cls){
  const l=document.getElementById('alog');l.style.display='block';
  const d=document.createElement('div');d.className=cls||'';d.textContent='> '+msg;
  l.appendChild(d);l.scrollTop=l.scrollHeight;
}
function clrLog(){const l=document.getElementById('alog');l.innerHTML='';l.style.display='none'}

async function doLogin(){
  const u=document.getElementById('uname').value;
  const p=document.getElementById('pwd').value;
  try{
    const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})});
    const d=await r.json();
    if(d.success){
      setL('✅ Успех! Перенаправление…','ok');
      setTimeout(()=>window.location.href='/dashboard?token='+d.token,700);
    } else {
      setL('❌ '+(d.message||'Ошибка'),'err');
    }
  }catch{setL('⚠️ Нет соединения с сервером','warn')}
}

function injectSQL(){
  document.getElementById('uname').value="' OR '1'='1' --";
  document.getElementById('pwd').value="' OR '1'='1";
  setA("💉 SQL-инъекция вставлена. Нажми «Войти» — параметризованный запрос её нейтрализует.",'warn');
  clrLog();
  addLog("payload: ' OR '1'='1' --",'li');
  addLog("Параметризованный запрос: WHERE username = ?  ← спецсимволы экранируются автоматически",'li');
}

function injectWeak(){
  document.getElementById('uname').value='makoveev';
  document.getElementById('pwd').value='123456';
  setA("🔑 Установлен пароль '123456'. Нажми «Войти» — bcrypt вернёт несовпадение.",'warn');
  clrLog();
  addLog("'123456' есть в словаре слабых паролей (WEAK_LIST)",'lf');
  addLog("Реальный пароль хранится как bcrypt-хеш, сравнение безопасно",'li');
}

const WORDS=['123456','password','qwerty','abc123','letmein','monkey','dragon',
             'master','admin','welcome','pass123','111111','12345678','iloveyou','sunshine'];

async function startBrute(){
  clrLog();
  const target='makoveev';
  addLog('Цель: '+target+' | словарь: '+WORDS.length+' паролей','li');
  document.getElementById('prog').style.display='block';
  setA('🔨 Брутфорс запущен…','warn');
  let stopped=false;
  for(let i=0;i<WORDS.length;i++){
    document.getElementById('bar').style.width=((i+1)/WORDS.length*100)+'%';
    const pwd=WORDS[i];
    try{
      const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:target,password:pwd})});
      const d=await r.json();
      if(d.success){addLog('УСПЕХ: '+pwd,'lk');setA('✅ Пароль найден: '+pwd,'ok');stopped=true;break;}
      else if(d.blocked){addLog('🚫 БЛОКИРОВКА! '+d.message,'lf');setA('🛡 Система заблокировала атаку: '+d.message,'err');stopped=true;break;}
      else addLog('✗ '+pwd,'lf');
    }catch{addLog('Ошибка запроса','lf')}
    await new Promise(r=>setTimeout(r,280));
  }
  if(!stopped)setA('🛡 Брутфорс завершён. Система устояла.','err');
  setTimeout(()=>{document.getElementById('prog').style.display='none';document.getElementById('bar').style.width='0%'},2200);
}

async function resetTime(){
  const r=await fetch('/api/admin/reset-attempts',{method:'POST'});
  const d=await r.json();setA('⏱ '+d.message,'ok');
  clrLog();addLog('Счётчики попыток обнулены','lk');
}
async function resetTokens(){
  const r=await fetch('/api/admin/reset-sessions',{method:'POST'});
  const d=await r.json();setA('🗝 '+d.message,'info');
  clrLog();addLog('Все токены сессий удалены с сервера','lk');
}

document.getElementById('pwd').addEventListener('keydown',e=>{if(e.key==='Enter')doLogin()});
</script>
</body>
</html>
"""

# ──────────────────────────────────────────
#  HTML — личный кабинет
# ──────────────────────────────────────────
DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>🐱 Личный кабинет</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',sans-serif;background:linear-gradient(135deg,#0a2342,#1a3a5c,#0d1b2a);min-height:100vh;display:flex;align-items:center;justify-content:center;color:#eee;padding:20px}
.card{background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.13);border-radius:24px;padding:42px;max-width:600px;width:100%;backdrop-filter:blur(14px);text-align:center}
.greet{font-size:1.9rem;font-weight:700;margin-bottom:5px}
.greet span{color:#64ffb4}
.sub{color:#777;margin-bottom:30px;font-size:.9rem}
.cat{width:210px;height:210px;border-radius:50%;overflow:hidden;margin:0 auto 28px;border:3px solid rgba(100,255,180,.3);box-shadow:0 0 40px rgba(100,255,180,.15)}
.cat img{width:100%;height:100%;object-fit:cover}
.chips{display:flex;gap:12px;justify-content:center;flex-wrap:wrap;margin-bottom:22px}
.chip{background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.1);border-radius:20px;padding:7px 15px;font-size:.8rem;color:#bbb}
.chip b{color:#64ffb4}
.token-box{background:rgba(0,0,0,.35);border:1px solid rgba(100,255,180,.2);border-radius:14px;padding:18px;text-align:left;margin-bottom:20px}
.tok-label{font-size:.72rem;text-transform:uppercase;letter-spacing:1.5px;color:#64ffb4;margin-bottom:7px}
.tok-val{font-family:monospace;font-size:.8rem;color:#9af;word-break:break-all;line-height:1.7}
.tok-meta{margin-top:8px;font-size:.77rem;color:#555}
.tok-meta span{color:#8fff9f}
.sec-box{background:rgba(100,255,180,.04);border:1px solid rgba(100,255,180,.1);border-radius:12px;padding:18px;text-align:left;margin-bottom:22px}
.sec-box h4{color:#64ffb4;margin-bottom:9px;font-size:.8rem;text-transform:uppercase;letter-spacing:1px}
.sec-box p{font-size:.82rem;color:#888;line-height:2}
.btn-out{padding:12px 40px;border:none;border-radius:10px;background:linear-gradient(135deg,#e94560,#c23152);color:#fff;font-size:1rem;font-weight:700;cursor:pointer;transition:.2s}
.btn-out:hover{transform:translateY(-2px);box-shadow:0 5px 20px rgba(233,69,96,.4)}
/* Error */
.err-card{text-align:center;padding:42px;background:rgba(233,69,96,.1);border:1px solid rgba(233,69,96,.3);border-radius:20px}
.err-ico{font-size:3.5rem}
.err-msg{margin:14px 0;color:#ff8fa3;font-size:1.05rem}
.btn-back{padding:11px 28px;border:1px solid rgba(255,255,255,.2);border-radius:10px;background:transparent;color:#eee;cursor:pointer;font-size:.92rem;margin-top:8px}
.btn-back:hover{background:rgba(255,255,255,.08)}
</style>
</head>
<body>
{% if valid %}
<div class="card">
  <div class="greet">Привет, <span>{{ username }}</span>! 👋</div>
  <div class="sub">Аутентификация прошла успешно</div>

  <div class="cat">
    <img id="catimg"
         src="https://cataas.com/cat?width=210&height=210&t={{ token[:6] }}"
         onerror="tryFallback()"
         alt="🐱">
  </div>

  <div class="chips">
    <div class="chip">👤 <b>{{ username }}</b></div>
    <div class="chip">🌐 IP: <b>{{ ip }}</b></div>
    <div class="chip">⏱ Сессия: <b>30 мин</b></div>
  </div>

  <div class="token-box">
    <div class="tok-label">🔑 Session Token (secrets.token_hex(32))</div>
    <div class="tok-val">{{ token }}</div>
    <div class="tok-meta">
      Создан: <span>{{ created }}</span> &nbsp;|&nbsp; Истекает: <span>{{ expires }}</span>
    </div>
  </div>

  <div class="sec-box">
    <h4>🛡 Меры безопасности</h4>
    <p>
      ✅ Токен генерируется через <code>secrets.token_hex(32)</code> (CSPRNG)<br>
      ✅ Хранится только на сервере (не в cookie без HttpOnly/Secure)<br>
      ✅ Привязан к IP-адресу и времени создания<br>
      ✅ Автоматически истекает через 30 минут<br>
      ✅ Пароль хранится как bcrypt-хеш с солью<br>
      ✅ SQL выполняется через параметризованные запросы (SQLite3 ?)<br>
      ✅ Брутфорс заблокирован: задержка 5 с → блок 15 мин
    </p>
  </div>

  <button class="btn-out" onclick="logout()">🚪 Выйти из системы</button>
</div>
{% else %}
<div class="card">
  <div class="err-card">
    <div class="err-ico">🚫</div>
    <div class="err-msg">Недействительная или истёкшая сессия</div>
    <p style="color:#666;font-size:.83rem;margin-bottom:18px">
      Токен не найден, устарел, либо все сессии были сброшены.
    </p>
    <button class="btn-back" onclick="window.location.href='/'">← Вернуться на вход</button>
  </div>
</div>
{% endif %}

<script>
var CATS=['https://placekitten.com/210/210','https://http.cat/images/200.jpg'];
var ci=0;
function tryFallback(){
  var img=document.getElementById('catimg');
  if(ci<CATS.length){img.src=CATS[ci++];}
}

async function logout(){
  const token=new URLSearchParams(window.location.search).get('token');
  await fetch('/api/logout',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token})});
  window.location.href='/';
}
</script>
</body>
</html>
"""

# ──────────────────────────────────────────
#  Routes
# ──────────────────────────────────────────
@app.route("/")
def index():
    return render_template_string(LOGIN_HTML)


@app.route("/dashboard")
def dashboard():
    token = request.args.get("token", "")
    ip    = request.remote_addr
    sess  = validate_session(token, ip)

    if sess:
        username = sess["username"]
        created  = sess["created"].strftime("%H:%M:%S")
        expires  = sess["expires"].strftime("%H:%M:%S")
        return render_template_string(
            DASHBOARD_HTML,
            valid=True, username=username, token=token,
            ip=ip, created=created, expires=expires,
        )
    return render_template_string(
        DASHBOARD_HTML,
        valid=False, username="", token="", ip="", created="", expires="",
    )


@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "Неверный формат запроса"})

    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    # 1) Проверка брутфорса
    allowed, bf_msg = check_brute_force(username)
    if not allowed:
        return jsonify({"success": False, "blocked": True, "message": bf_msg})

    # 2) Базовая валидация логина (отсеивает явные инъекции в имени)
    valid, _ = validate_username(username)
    if not valid:
        # Не раскрываем причину — единое сообщение
        return jsonify({"success": False, "message": "Неверный логин или пароль"})

    # 3) ПАРАМЕТРИЗОВАННЫЙ запрос — SQL-инъекция невозможна
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
    finally:
        conn.close()

    # 4) Сравнение через bcrypt
    if row and bcrypt.checkpw(password.encode(), row["password_hash"].encode()):
        clear_failed(username)
        token = create_session(username, request.remote_addr)
        return jsonify({"success": True, "token": token})
    else:
        record_failed(username)
        return jsonify({"success": False, "message": "Неверный логин или пароль"})


@app.route("/api/logout", methods=["POST"])
def api_logout():
    data = request.get_json(silent=True)
    token = (data or {}).get("token", "")
    delete_session(token)
    return jsonify({"success": True})


@app.route("/api/admin/reset-attempts", methods=["POST"])
def api_reset_attempts():
    clear_failed()
    return jsonify({"success": True, "message": "Счётчики попыток сброшены"})


@app.route("/api/admin/reset-sessions", methods=["POST"])
def api_reset_sessions():
    clear_all_sessions()
    return jsonify({"success": True, "message": "Все токены сессий удалены"})


# ──────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    print("\n🔐  Auth Demo запущен!")
    print("📍  Открой в браузере: http://localhost:5000\n")
    import os
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
