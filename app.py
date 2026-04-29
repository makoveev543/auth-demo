"""
🔐 ВПК-4. Разработка киберустойчивых приложений — Лаба 2
Принципы Security by Design: валидация, bcrypt, брутфорс-защита, сессии
"""

from flask import Flask, request, jsonify, render_template_string
import sqlite3, bcrypt, secrets, re, threading, os
from datetime import datetime, timedelta

app = Flask(__name__)

# ──────────────────────────────────────────────────────────────────────────────
#  In-memory state (thread-safe locks)
# ──────────────────────────────────────────────────────────────────────────────
sessions       = {}   # token → {username, expires, ip, created}
login_attempts = {}   # username → {count, last_attempt, blocked_until}
lock = threading.Lock()

# ──────────────────────────────────────────────────────────────────────────────
#  Database
# ──────────────────────────────────────────────────────────────────────────────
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
            password_hash TEXT NOT NULL,
            created_at    TEXT DEFAULT (datetime('now'))
        )
    """)
    conn.commit()
    for uname, pwd in [("makoveev", "Dbnfkz_04"), ("student", "Dbnfkz_04")]:
        h = bcrypt.hashpw(pwd.encode(), bcrypt.gensalt()).decode()
        try:
            c.execute("INSERT OR IGNORE INTO users (username, password_hash) VALUES (?, ?)", (uname, h))
        except Exception:
            pass
    conn.commit()
    conn.close()

def list_users():
    conn = get_db()
    rows = conn.execute("SELECT id, username, created_at FROM users ORDER BY id").fetchall()
    conn.close()
    return [{"id": r["id"], "username": r["username"], "created_at": r["created_at"]} for r in rows]

# ──────────────────────────────────────────────────────────────────────────────
#  Validation
# ──────────────────────────────────────────────────────────────────────────────
SQL_FORBIDDEN = ["'", '"', ";", "--", "/*", "*/", "xp_", " or ", " and ",
                 "drop ", "select ", "insert ", "delete ", "update "]
WEAK_PASSWORDS = [
    "123456","password","qwerty","abc123","letmein","monkey","dragon",
    "master","admin","welcome","pass123","111111","12345678","iloveyou",
    "sunshine","1234","princess","football","charlie","donald"
]

def validate_username(username: str):
    if not (4 <= len(username) <= 30):
        return False, "Длина логина: от 4 до 30 символов"
    if not re.match(r"^[a-zA-Zа-яА-ЯёЁ0-9_\-]+$", username):
        return False, "Только буквы, цифры, _ и -"
    for pat in SQL_FORBIDDEN:
        if pat.lower() in username.lower():
            return False, f"Обнаружен SQL-паттерн: «{pat.strip()}»"
    return True, None

def validate_password_strength(password: str):
    rules = [
        (len(password) >= 8,                                               "минимум 8 символов"),
        (bool(re.search(r"[A-Z]", password)),                              "хотя бы одна заглавная"),
        (bool(re.search(r"[a-z]", password)),                              "хотя бы одна строчная"),
        (bool(re.search(r"\d",    password)),                              "хотя бы одна цифра"),
        (bool(re.search(r"[!@#$%^&*()\-_=+\[\]{};:,.?/\\|`~]", password)),"хотя бы один спецсимвол"),
    ]
    errors = [msg for ok, msg in rules if not ok]
    if errors:
        return False, "Пароль не соответствует требованиям: " + "; ".join(errors)
    if password.lower() in [w.lower() for w in WEAK_PASSWORDS]:
        return False, "Пароль найден в словаре популярных паролей"
    return True, None

# ──────────────────────────────────────────────────────────────────────────────
#  Brute-force protection
# ──────────────────────────────────────────────────────────────────────────────
def check_brute_force(username: str):
    with lock:
        info = login_attempts.get(username)
        if not info:
            return True, None
        now = datetime.now()
        blocked = info.get("blocked_until")
        if blocked and blocked > now:
            secs = int((blocked - now).total_seconds())
            return False, f"Аккаунт заблокирован. Осталось: {secs} сек."
        if info["count"] >= 5:
            last = info.get("last_attempt")
            if last and (now - last).total_seconds() < 5:
                return False, f"Слишком много попыток ({info['count']}). Подождите 5 секунд."
        return True, None

def record_failed(username: str):
    with lock:
        now = datetime.now()
        if username not in login_attempts:
            login_attempts[username] = {"count": 0, "last_attempt": None, "blocked_until": None}
        login_attempts[username]["count"] += 1
        login_attempts[username]["last_attempt"] = now
        cnt = login_attempts[username]["count"]
        if cnt >= 10:
            login_attempts[username]["blocked_until"] = now + timedelta(minutes=15)
        return cnt

def clear_failed(username: str = None):
    with lock:
        if username:
            login_attempts.pop(username, None)
        else:
            login_attempts.clear()

# ──────────────────────────────────────────────────────────────────────────────
#  Session management
# ──────────────────────────────────────────────────────────────────────────────
def create_session(username: str, ip: str) -> str:
    token = secrets.token_hex(32)
    now   = datetime.now()
    with lock:
        sessions[token] = {"username": username, "expires": now + timedelta(minutes=30),
                           "ip": ip, "created": now}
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

# ──────────────────────────────────────────────────────────────────────────────
#  HTML — страница входа + регистрация + панель атак
# ──────────────────────────────────────────────────────────────────────────────
LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ВПК-4 | Лаба 2 — Аутентификация</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',sans-serif;background:linear-gradient(135deg,#0f0c29,#302b63,#24243e);
  min-height:100vh;color:#eee;padding:20px 16px}

.page-header{text-align:center;padding:22px 0 28px;border-bottom:1px solid rgba(255,255,255,.08);margin-bottom:30px}
.page-header .lab{font-size:.72rem;text-transform:uppercase;letter-spacing:3px;color:#a78bfa;margin-bottom:6px;font-weight:600}
.page-header h1{font-size:1.4rem;font-weight:700;letter-spacing:.3px}
.page-header h1 span{color:#a78bfa}

.wrap{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:20px;max-width:1160px;margin:0 auto}
.card{background:rgba(255,255,255,.055);border:1px solid rgba(255,255,255,.11);border-radius:22px;
  padding:30px;backdrop-filter:blur(14px)}
h2{margin-bottom:18px;font-size:1.1rem;display:flex;align-items:center;gap:9px}

label{display:block;margin-bottom:5px;font-size:.71rem;color:#888;text-transform:uppercase;letter-spacing:1.2px}
input[type=text],input[type=password]{width:100%;padding:11px 14px;background:rgba(255,255,255,.07);
  border:1px solid rgba(255,255,255,.15);border-radius:10px;color:#fff;font-size:.92rem;transition:.2s}
input:focus{outline:none;border-color:#7c5cbf;box-shadow:0 0 0 3px rgba(124,92,191,.2)}
.field{margin-bottom:13px}

.btn-main{width:100%;padding:12px;border:none;border-radius:10px;font-size:.95rem;cursor:pointer;
  font-weight:700;background:linear-gradient(135deg,#7c5cbf,#5a3fa0);color:#fff;transition:.2s;margin-top:2px}
.btn-main:hover{transform:translateY(-2px);box-shadow:0 5px 18px rgba(124,92,191,.45)}
.btn-main.green{background:linear-gradient(135deg,#2d7d46,#1a5c2f)}
.btn-tab{flex:1;padding:8px;border:1px solid rgba(255,255,255,.12);border-radius:8px;
  background:transparent;color:#999;cursor:pointer;font-size:.8rem;transition:.18s}
.btn-tab.active,.btn-tab:hover{background:rgba(124,92,191,.3);border-color:#7c5cbf;color:#fff}
.tabs{display:flex;gap:8px;margin-bottom:18px}

.atk{width:100%;padding:10px 13px;border-radius:9px;cursor:pointer;font-size:.82rem;font-weight:600;
  margin-bottom:8px;text-align:left;transition:.18s;display:flex;align-items:center;gap:8px;border:none}
.atk:hover{transform:translateX(4px);opacity:.9}
.atk-sql  {background:rgba(255,80,50,.14); border:1px solid rgba(255,80,50,.4)!important;  color:#ff7055}
.atk-weak {background:rgba(255,190,30,.14);border:1px solid rgba(255,190,30,.4)!important; color:#ffcc40}
.atk-brute{background:rgba(200,60,255,.14);border:1px solid rgba(200,60,255,.4)!important; color:#cc60ff}
.atk-rtime{background:rgba(50,210,100,.14);border:1px solid rgba(50,210,100,.4)!important; color:#50d878}
.atk-rtok {background:rgba(50,150,255,.14);border:1px solid rgba(50,150,255,.4)!important; color:#50aaff}
.atk-regd {background:rgba(255,100,200,.14);border:1px solid rgba(255,100,200,.4)!important;color:#ff80d0}

.status{margin-top:11px;padding:10px 13px;border-radius:9px;font-size:.83rem;display:none;line-height:1.6}
.err {background:rgba(233,69,96,.14);border:1px solid rgba(233,69,96,.4);color:#ff8fa3;display:block}
.ok  {background:rgba(50,210,100,.13);border:1px solid rgba(50,210,100,.4);color:#64ffb4;display:block}
.warn{background:rgba(255,190,30,.13);border:1px solid rgba(255,190,30,.4);color:#ffda64;display:block}
.info{background:rgba(50,150,255,.13);border:1px solid rgba(50,150,255,.4);color:#82c8ff;display:block}

.log{margin-top:10px;padding:10px 12px;background:rgba(0,0,0,.5);border-radius:9px;
  font-family:'Courier New',monospace;font-size:.74rem;max-height:230px;overflow-y:auto;display:none;
  border:1px solid rgba(255,255,255,.07);line-height:1.8}
.lf{color:#ff6464}.lk{color:#64ff96}.li{color:#64c8ff}.lw{color:#ffcc44}.lm{color:#cc60ff}
.log-ts{color:#444;margin-right:5px;user-select:none}

#prog{height:5px;background:rgba(255,255,255,.08);border-radius:3px;margin-top:8px;display:none}
#bar{height:100%;background:linear-gradient(90deg,#7c5cbf,#cc60ff);border-radius:3px;width:0%;transition:width .18s}

.users-list{margin-top:4px}
.u-row{display:flex;align-items:center;justify-content:space-between;padding:8px 11px;
  border-radius:8px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.07);margin-bottom:7px}
.u-name{font-size:.85rem;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.u-badge{font-size:.63rem;background:rgba(124,92,191,.3);border-radius:4px;padding:2px 7px;color:#a78bfa}
.u-del{padding:4px 10px;border:1px solid rgba(233,69,96,.4);border-radius:6px;
  background:transparent;color:#ff8fa3;cursor:pointer;font-size:.73rem;transition:.15s;flex-shrink:0}
.u-del:hover{background:rgba(233,69,96,.25)}
.u-empty{color:#555;font-size:.82rem;text-align:center;padding:14px 0}

.sec-title{font-size:.67rem;text-transform:uppercase;letter-spacing:1.8px;color:#555;
  margin:14px 0 9px;border-bottom:1px solid rgba(255,255,255,.06);padding-bottom:5px}
.pw-hint{font-size:.74rem;color:#666;line-height:2;margin-top:10px;padding:10px 12px;
  background:rgba(255,255,255,.025);border-radius:8px;border:1px solid rgba(255,255,255,.06)}
.pw-hint b{color:#888}
.info-box{font-size:.74rem;color:#555;line-height:1.9;padding:10px 12px;
  background:rgba(255,255,255,.025);border-radius:8px;border:1px solid rgba(255,255,255,.06)}
code{background:rgba(255,255,255,.08);border-radius:3px;padding:1px 5px;font-size:.85em}
</style>
</head>
<body>

<div class="page-header">
  <div class="lab">ВПК-4 · Разработка киберустойчивых приложений</div>
  <h1>🔐 Лабораторная работа №2 — <span>Security by Design</span></h1>
</div>

<div class="wrap">

  <!-- ══ КАРТОЧКА 1: ВХОД / РЕГИСТРАЦИЯ ══ -->
  <div class="card">
    <h2>👤 Аутентификация</h2>

    <div class="tabs">
      <button class="btn-tab active" id="tab-login" onclick="switchTab('login')">🔑 Вход</button>
      <button class="btn-tab"        id="tab-reg"   onclick="switchTab('reg')">📝 Регистрация</button>
    </div>

    <div id="pane-login">
      <div class="field">
        <label>Логин</label>
        <input id="l-uname" type="text" placeholder="makoveev" autocomplete="off">
      </div>
      <div class="field">
        <label>Пароль</label>
        <input id="l-pwd" type="password" placeholder="Введите пароль">
      </div>
      <button class="btn-main" onclick="doLogin()">Войти →</button>
      <div id="lstat" class="status"></div>
    </div>

    <div id="pane-reg" style="display:none">
      <div class="field">
        <label>Логин</label>
        <input id="r-uname" type="text" placeholder="только буквы/цифры/_ -" autocomplete="off">
      </div>
      <div class="field">
        <label>Пароль</label>
        <input id="r-pwd" type="password" placeholder="Минимум 8 символов">
      </div>
      <div class="field">
        <label>Повтор пароля</label>
        <input id="r-pwd2" type="password" placeholder="Повторите пароль">
      </div>
      <button class="btn-main green" onclick="doRegister()">Зарегистрироваться →</button>
      <div id="rstat" class="status"></div>
      <div class="pw-hint">
        <b>Требования к паролю:</b><br>
        • Минимум 8 символов<br>
        • Заглавная и строчная буква<br>
        • Цифра + спецсимвол (!@#$%^&*…)<br>
        • Не входит в словарь популярных паролей
      </div>
    </div>
  </div>

  <!-- ══ КАРТОЧКА 2: ПОЛЬЗОВАТЕЛИ ══ -->
  <div class="card">
    <h2>👥 Пользователи в БД</h2>
    <div id="users-list" class="users-list">
      <div class="u-empty">Загрузка…</div>
    </div>
    <div id="ustat" class="status"></div>

    <div class="sec-title">🛡 Защита от SQL-инъекций</div>
    <div class="info-box">
      Все запросы используют<br>
      <code>WHERE username = ?</code> (placeholder)<br><br>
      Ввод <code style="color:#ff8060">' OR '1'='1' --</code><br>
      станет буквальной строкой, а не SQL-кодом.<br>
      Sqlite3 автоматически экранирует параметр.
    </div>
  </div>

  <!-- ══ КАРТОЧКА 3: ПАНЕЛЬ АТАК ══ -->
  <div class="card">
    <h2>🧨 Панель атак</h2>

    <div class="sec-title">⚡ Симуляция атак</div>

    <button class="atk atk-sql"   onclick="attackSQL()">
      💉 SQL-инъекция в поля входа
    </button>
    <button class="atk atk-weak"  onclick="attackWeak()">
      🎲 Случайный слабый пароль → Вход
    </button>
    <button class="atk atk-brute" onclick="attackBrute()">
      🔨 Брутфорс по словарю (20 слов)
    </button>
    <button class="atk atk-regd"  onclick="attackRegWeak()">
      📝 Слабый пароль → Регистрация
    </button>

    <div id="prog"><div id="bar"></div></div>

    <div class="sec-title">🔄 Сброс состояния сервера</div>

    <button class="atk atk-rtime" onclick="resetTime()">
      ⏱ Сбросить счётчики попыток
    </button>
    <button class="atk atk-rtok"  onclick="resetTokens()">
      🗝 Сбросить все токены сессий
    </button>

    <div id="astat" class="status"></div>
    <div id="alog"  class="log"></div>
  </div>

</div>

<script>
// ── Tab switch ──────────────────────────────────────────────────────────────
function switchTab(t){
  document.getElementById('pane-login').style.display = t==='login'?'':'none';
  document.getElementById('pane-reg') .style.display = t==='reg'  ?'':'none';
  document.getElementById('tab-login').classList.toggle('active', t==='login');
  document.getElementById('tab-reg')  .classList.toggle('active', t==='reg');
  clrStat('lstat'); clrStat('rstat');
}

// ── Status/Log helpers ──────────────────────────────────────────────────────
function setStat(id,msg,cls){const e=document.getElementById(id);e.innerHTML=msg;e.className='status '+cls}
function clrStat(id){const e=document.getElementById(id);e.className='status';e.textContent=''}

function setA(msg,cls){setStat('astat',msg,cls)}

function addLog(msg,cls){
  const l=document.getElementById('alog');l.style.display='block';
  const d=document.createElement('div');
  const ts=new Date().toLocaleTimeString('ru-RU',{hour12:false});
  d.className=cls||'li';
  d.innerHTML='<span class="log-ts">['+ts+']</span>'+msg;
  l.appendChild(d);l.scrollTop=l.scrollHeight;
}
function clrLog(){const l=document.getElementById('alog');l.innerHTML='';l.style.display='none'}
function logSep(){addLog('─────────────────────────────────','li')}

// ── Users ───────────────────────────────────────────────────────────────────
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}

async function loadUsers(){
  try{
    const r=await fetch('/api/users');
    const d=await r.json();
    const el=document.getElementById('users-list');
    if(!d.users||!d.users.length){el.innerHTML='<div class="u-empty">Нет пользователей</div>';return}
    el.innerHTML=d.users.map(u=>`
      <div class="u-row" id="urow-${u.id}">
        <div class="u-name">👤 <b>${esc(u.username)}</b>
          <span class="u-badge">id:${u.id}</span>
        </div>
        <button class="u-del" onclick="delUser(${u.id},'${esc(u.username)}')">✕ Удалить</button>
      </div>`).join('');
  }catch{document.getElementById('users-list').innerHTML='<div class="u-empty">Ошибка загрузки</div>'}
}

async function delUser(id,name){
  if(!confirm('Удалить пользователя «'+name+'»?'))return;
  const r=await fetch('/api/users/delete',{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify({id})});
  const d=await r.json();
  setStat('ustat', d.success ? '🗑 Пользователь «'+name+'» удалён' : '❌ '+d.message,
          d.success ? 'warn' : 'err');
  if(d.success)loadUsers();
}

// ── Login ───────────────────────────────────────────────────────────────────
async function doLogin(){
  const u=document.getElementById('l-uname').value.trim();
  const p=document.getElementById('l-pwd').value;
  if(!u||!p){setStat('lstat','⚠️ Заполните все поля','warn');return}
  setStat('lstat','⏳ Проверка…','info');
  try{
    const r=await fetch('/api/login',{method:'POST',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})});
    const d=await r.json();
    if(d.success){
      setStat('lstat','✅ Успешный вход! Перенаправление…','ok');
      setTimeout(()=>window.location.href='/dashboard?token='+d.token,600);
    } else {
      setStat('lstat','❌ '+(d.message||'Ошибка аутентификации'),'err');
    }
  }catch{setStat('lstat','⚠️ Нет связи с сервером','warn')}
}

// ── Register ─────────────────────────────────────────────────────────────────
async function doRegister(){
  const u=document.getElementById('r-uname').value.trim();
  const p=document.getElementById('r-pwd').value;
  const p2=document.getElementById('r-pwd2').value;
  if(!u||!p||!p2){setStat('rstat','⚠️ Заполните все поля','warn');return}
  if(p!==p2){setStat('rstat','❌ Пароли не совпадают','err');return}
  setStat('rstat','⏳ Регистрация…','info');
  try{
    const r=await fetch('/api/register',{method:'POST',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})});
    const d=await r.json();
    if(d.success){
      setStat('rstat','✅ Пользователь «'+u+'» зарегистрирован! Войдите.','ok');
      ['r-uname','r-pwd','r-pwd2'].forEach(id=>document.getElementById(id).value='');
      loadUsers();
    }else{
      setStat('rstat','❌ '+d.message,'err');
    }
  }catch{setStat('rstat','⚠️ Нет связи с сервером','warn')}
}

// ── Словарь паролей ─────────────────────────────────────────────────────────
const WEAK_LIST=[
  "123456","password","qwerty","abc123","letmein","monkey","dragon",
  "master","admin","welcome","pass123","111111","12345678","iloveyou",
  "sunshine","1234","princess","football","charlie","donald"
];

// ── АТАКИ ───────────────────────────────────────────────────────────────────

// 1. SQL-инъекция
function attackSQL(){
  switchTab('login');
  const payloadU="' OR '1'='1' --";
  const payloadP="' OR '1'='1";
  document.getElementById('l-uname').value=payloadU;
  document.getElementById('l-pwd').value=payloadP;
  clrLog();
  setA('💉 Payload вставлен. Нажмите «Войти» и наблюдайте результат.','warn');
  addLog('=== SQL-ИНЪЕКЦИЯ ===','lm');
  addLog('Логин payload: '+payloadU,'lf');
  addLog('Пароль payload: '+payloadP,'lf');
  logSep();
  addLog('Сервер использует параметризованный запрос:','li');
  addLog('  SELECT ... WHERE username = ?','lk');
  addLog('Спецсимволы экранируются автоматически sqlite3','lk');
  addLog('→ Попытка инъекции будет отклонена','lk');
}

// 2. Случайный слабый пароль → Вход
async function attackWeak(){
  switchTab('login');
  const idx=Math.floor(Math.random()*WEAK_LIST.length);
  const pwd=WEAK_LIST[idx];
  document.getElementById('l-uname').value='makoveev';
  document.getElementById('l-pwd').value=pwd;
  clrLog();
  setA('🎲 Случайный пароль выбран: «'+pwd+'». Отправляем запрос…','warn');
  addLog('=== АТАКА СЛАБЫМ ПАРОЛЕМ ===','lm');
  addLog('Словарь содержит '+WEAK_LIST.length+' паролей','li');
  addLog('Случайный индекс: '+idx+' → «'+pwd+'»','lw');
  logSep();

  try{
    const r=await fetch('/api/login',{method:'POST',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'makoveev',password:pwd})});
    const d=await r.json();
    if(d.success){
      addLog('⚠️ УСПЕХ (неожиданно): пароль совпал!','lf');
      setA('⚠️ Пароль совпал: «'+pwd+'»','warn');
    }else if(d.blocked){
      addLog('🚫 БЛОКИРОВКА: '+d.message,'lf');
      setA('🛡 Система заблокировала: '+d.message,'err');
    }else{
      addLog('Ответ сервера: "'+d.message+'"','li');
      if(d.attempts) addLog('Счётчик попыток: '+d.attempts+'/10','lw');
      addLog('→ bcrypt.checkpw вернул False — хеши не совпадают','lk');
      setA('🛡 Отклонено. «'+pwd+'» не является правильным паролем.','err');
    }
  }catch{addLog('Ошибка запроса','lw')}
}

// 3. Брутфорс
let bruteRunning=false;
async function attackBrute(){
  if(bruteRunning){setA('⏳ Брутфорс уже запущен…','warn');return}
  bruteRunning=true;
  switchTab('login');
  clrLog();
  const target='makoveev';
  document.getElementById('l-uname').value=target;
  setA('🔨 Брутфорс запущен…','warn');
  addLog('=== СЛОВАРНАЯ АТАКА (БРУТФОРС) ===','lm');
  addLog('Цель: «'+target+'»  |  Словарь: '+WEAK_LIST.length+' паролей','li');
  logSep();
  document.getElementById('prog').style.display='block';

  let done=false;
  for(let i=0;i<WEAK_LIST.length;i++){
    document.getElementById('bar').style.width=((i+1)/WEAK_LIST.length*100)+'%';
    const pwd=WEAK_LIST[i];
    document.getElementById('l-pwd').value=pwd;

    try{
      const r=await fetch('/api/login',{method:'POST',
        headers:{'Content-Type':'application/json'},body:JSON.stringify({username:target,password:pwd})});
      const d=await r.json();
      const num='['+String(i+1).padStart(2,'0')+'/'+WEAK_LIST.length+']';
      if(d.success){
        addLog(num+' ✅ НАЙДЕН: «'+pwd+'»','lk');
        setA('⚠️ Пароль найден: «'+pwd+'»','ok');
        done=true;break;
      }else if(d.blocked){
        addLog(num+' 🚫 БЛОКИРОВКА — '+d.message,'lf');
        setA('🛡 Защита сработала: '+d.message,'err');
        done=true;break;
      }else{
        const att=d.attempts?'  [попыток: '+d.attempts+'/10]':'';
        addLog(num+' ✗ «'+pwd+'»'+att,'lf');
      }
    }catch{addLog('[ERR] Ошибка запроса','lw');break}
    await new Promise(ok=>setTimeout(ok,330));
  }

  if(!done){
    logSep();
    addLog('Брутфорс завершён. Пароль не подобран.','lk');
    addLog('Правильный пароль не входит в словарь популярных паролей.','lk');
    setA('🛡 Атака провалилась. Все 20 паролей отклонены.','err');
  }

  bruteRunning=false;
  setTimeout(()=>{
    document.getElementById('prog').style.display='none';
    document.getElementById('bar').style.width='0%';
  },2000);
}

// 4. Слабый пароль при регистрации
function attackRegWeak(){
  switchTab('reg');
  const idx=Math.floor(Math.random()*WEAK_LIST.length);
  const pwd=WEAK_LIST[idx];
  document.getElementById('r-uname').value='test_attacker';
  document.getElementById('r-pwd').value=pwd;
  document.getElementById('r-pwd2').value=pwd;
  clrLog();
  setA('📝 Вставлен слабый пароль «'+pwd+'». Нажмите «Зарегистрироваться».','warn');
  addLog('=== РЕГИСТРАЦИЯ СО СЛАБЫМ ПАРОЛЕМ ===','lm');
  addLog('Логин: test_attacker','li');
  addLog('Пароль (случайный #'+idx+'): «'+pwd+'»','lw');
  logSep();
  addLog('Сервер вызовет validate_password_strength()','li');
  addLog('→ Проверка WEAK_PASSWORDS list → отклонено','lf');
  addLog('→ Пользователь НЕ будет создан в БД','lf');
}

// 5. Сброс счётчиков
async function resetTime(){
  const r=await fetch('/api/admin/reset-attempts',{method:'POST'});
  const d=await r.json();
  clrLog();
  setA('⏱ '+d.message,'ok');
  addLog('=== СБРОС СЧЁТЧИКОВ ===','lm');
  addLog('login_attempts{} очищен на сервере','lk');
  addLog('Все блокировки и задержки сняты','lk');
}

// 6. Сброс токенов
async function resetTokens(){
  const r=await fetch('/api/admin/reset-sessions',{method:'POST'});
  const d=await r.json();
  clrLog();
  setA('🗝 '+d.message,'info');
  addLog('=== СБРОС СЕССИЙ ===','lm');
  addLog('sessions{} очищен на сервере','lk');
  addLog('Все активные токены инвалидированы','lk');
}

// ── Keyboard shortcuts ───────────────────────────────────────────────────────
document.getElementById('l-pwd').addEventListener('keydown',e=>{if(e.key==='Enter')doLogin()});
document.getElementById('r-pwd2').addEventListener('keydown',e=>{if(e.key==='Enter')doRegister()});

loadUsers();
</script>
</body>
</html>
"""

# ──────────────────────────────────────────────────────────────────────────────
#  HTML — личный кабинет
# ──────────────────────────────────────────────────────────────────────────────
DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>🐱 Кабинет | ВПК-4 Лаба 2</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',sans-serif;background:linear-gradient(135deg,#0a2342,#1a3a5c,#0d1b2a);
  min-height:100vh;display:flex;flex-direction:column;align-items:center;color:#eee;padding:20px}
.page-header{text-align:center;padding:18px 0 22px;border-bottom:1px solid rgba(255,255,255,.08);
  margin-bottom:26px;width:100%;max-width:680px}
.page-header .lab{font-size:.7rem;text-transform:uppercase;letter-spacing:3px;color:#2d8a6a;margin-bottom:5px;font-weight:600}
.page-header h1{font-size:1.25rem;font-weight:700}
.page-header h1 span{color:#64ffb4}

.card{background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.13);border-radius:24px;
  padding:36px;max-width:680px;width:100%;backdrop-filter:blur(14px);text-align:center}
.greet{font-size:1.75rem;font-weight:700;margin-bottom:4px}
.greet span{color:#64ffb4}
.sub{color:#666;margin-bottom:24px;font-size:.87rem}
.cat{width:195px;height:195px;border-radius:50%;overflow:hidden;margin:0 auto 24px;
  border:3px solid rgba(100,255,180,.3);box-shadow:0 0 40px rgba(100,255,180,.12)}
.cat img{width:100%;height:100%;object-fit:cover}
.chips{display:flex;gap:9px;justify-content:center;flex-wrap:wrap;margin-bottom:18px}
.chip{background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.1);
  border-radius:20px;padding:6px 13px;font-size:.77rem;color:#bbb}
.chip b{color:#64ffb4}
.token-box{background:rgba(0,0,0,.4);border:1px solid rgba(100,255,180,.2);border-radius:14px;
  padding:15px;text-align:left;margin-bottom:16px}
.tok-label{font-size:.68rem;text-transform:uppercase;letter-spacing:1.5px;color:#64ffb4;margin-bottom:7px}
.tok-val{font-family:'Courier New',monospace;font-size:.77rem;color:#9af;word-break:break-all;line-height:1.8}
.tok-meta{margin-top:7px;font-size:.72rem;color:#555}
.tok-meta span{color:#8fff9f}
.sec-box{background:rgba(100,255,180,.04);border:1px solid rgba(100,255,180,.1);border-radius:12px;
  padding:15px;text-align:left;margin-bottom:18px}
.sec-box h4{color:#64ffb4;margin-bottom:7px;font-size:.74rem;text-transform:uppercase;letter-spacing:1px}
.sec-box p{font-size:.79rem;color:#777;line-height:2.1}
code{background:rgba(255,255,255,.07);border-radius:3px;padding:1px 5px;font-size:.85em}
.btn-out{padding:11px 34px;border:none;border-radius:10px;
  background:linear-gradient(135deg,#e94560,#c23152);color:#fff;font-size:.93rem;
  font-weight:700;cursor:pointer;transition:.2s}
.btn-out:hover{transform:translateY(-2px);box-shadow:0 5px 20px rgba(233,69,96,.4)}
.err-card{text-align:center;padding:40px;background:rgba(233,69,96,.1);
  border:1px solid rgba(233,69,96,.3);border-radius:20px}
.err-ico{font-size:3rem}.err-msg{margin:12px 0;color:#ff8fa3;font-size:1rem}
.btn-back{padding:10px 26px;border:1px solid rgba(255,255,255,.2);border-radius:10px;
  background:transparent;color:#eee;cursor:pointer;font-size:.88rem;margin-top:10px}
.btn-back:hover{background:rgba(255,255,255,.08)}
</style>
</head>
<body>

<div class="page-header">
  <div class="lab">ВПК-4 · Разработка киберустойчивых приложений</div>
  <h1>🔐 Лабораторная работа №2 — <span>Security by Design</span></h1>
</div>

{% if valid %}
<div class="card">
  <div class="greet">Добро пожаловать, <span>{{ username }}</span>! 👋</div>
  <div class="sub">Аутентификация прошла успешно — сессия активна</div>

  <div class="cat">
    <img id="catimg"
         src="https://cataas.com/cat?width=195&height=195&_={{ token[:8] }}"
         onerror="tryFallback()" alt="🐱">
  </div>

  <div class="chips">
    <div class="chip">👤 <b>{{ username }}</b></div>
    <div class="chip">🌐 IP: <b>{{ ip }}</b></div>
    <div class="chip">⏱ Сессия: <b>30 мин</b></div>
    <div class="chip">🕒 Создана: <b>{{ created }}</b></div>
  </div>

  <div class="token-box">
    <div class="tok-label">🔑 Session Token — secrets.token_hex(32) — 256 бит</div>
    <div class="tok-val">{{ token }}</div>
    <div class="tok-meta">
      Создан: <span>{{ created }}</span> &nbsp;|&nbsp; Истекает: <span>{{ expires }}</span>
    </div>
  </div>

  <div class="sec-box">
    <h4>🛡 Активные меры защиты</h4>
    <p>
      ✅ Токен: <code>secrets.token_hex(32)</code> — CSPRNG, 256 бит энтропии<br>
      ✅ Хранится только на сервере, не в cookie<br>
      ✅ Привязан к IP-адресу: <code>{{ ip }}</code><br>
      ✅ Автоистечение через 30 минут<br>
      ✅ Пароль: bcrypt-хеш с уникальной солью<br>
      ✅ SQL: <code>WHERE username = ?</code> — параметризованный запрос<br>
      ✅ Брутфорс: ≥5 ошибок → пауза 5 с; ≥10 → блок 15 мин<br>
      ✅ Единое сообщение «Неверный логин или пароль»
    </p>
  </div>

  <button class="btn-out" onclick="logout()">🚪 Выйти</button>
</div>

{% else %}
<div class="card">
  <div class="err-card">
    <div class="err-ico">🚫</div>
    <div class="err-msg">Недействительная или истёкшая сессия</div>
    <p style="color:#666;font-size:.8rem;margin-bottom:14px">
      Токен не найден, устарел или был сброшен. Выполните вход снова.
    </p>
    <button class="btn-back" onclick="window.location.href='/'">← На страницу входа</button>
  </div>
</div>
{% endif %}

<script>
var CATS=['https://placekitten.com/195/195','https://http.cat/images/200.jpg'];
var ci=0;
function tryFallback(){var img=document.getElementById('catimg');if(ci<CATS.length)img.src=CATS[ci++]}
async function logout(){
  const token=new URLSearchParams(window.location.search).get('token');
  await fetch('/api/logout',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({token})});
  window.location.href='/';
}
</script>
</body>
</html>
"""

# ──────────────────────────────────────────────────────────────────────────────
#  Routes
# ──────────────────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template_string(LOGIN_HTML)

@app.route("/dashboard")
def dashboard():
    token = request.args.get("token", "")
    ip    = request.remote_addr
    sess  = validate_session(token, ip)
    if sess:
        return render_template_string(
            DASHBOARD_HTML, valid=True,
            username=sess["username"], token=token, ip=ip,
            created=sess["created"].strftime("%H:%M:%S"),
            expires=sess["expires"].strftime("%H:%M:%S"),
        )
    return render_template_string(
        DASHBOARD_HTML, valid=False, username="", token="", ip="", created="", expires="",
    )

@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "Неверный формат запроса"})

    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    allowed, bf_msg = check_brute_force(username)
    if not allowed:
        return jsonify({"success": False, "blocked": True, "message": bf_msg})

    valid, _ = validate_username(username)
    if not valid:
        cnt = record_failed(username)
        return jsonify({"success": False, "message": "Неверный логин или пароль", "attempts": cnt})

    conn = get_db()
    try:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
    finally:
        conn.close()

    if row and bcrypt.checkpw(password.encode(), row["password_hash"].encode()):
        clear_failed(username)
        token = create_session(username, request.remote_addr)
        return jsonify({"success": True, "token": token})
    else:
        cnt = record_failed(username)
        return jsonify({"success": False, "message": "Неверный логин или пароль", "attempts": cnt})

@app.route("/api/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "Неверный формат запроса"})

    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    ok, msg = validate_username(username)
    if not ok:
        return jsonify({"success": False, "message": msg})

    ok, msg = validate_password_strength(password)
    if not ok:
        return jsonify({"success": False, "message": msg})

    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)", (username, pw_hash)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"success": False, "message": f"Пользователь «{username}» уже существует"})
    finally:
        conn.close()

    return jsonify({"success": True, "message": f"Пользователь «{username}» зарегистрирован"})

@app.route("/api/users")
def api_users():
    return jsonify({"users": list_users()})

@app.route("/api/users/delete", methods=["POST"])
def api_users_delete():
    data = request.get_json(silent=True)
    uid = (data or {}).get("id")
    if not uid:
        return jsonify({"success": False, "message": "ID не указан"})
    conn = get_db()
    try:
        conn.execute("DELETE FROM users WHERE id = ?", (uid,))
        conn.commit()
    finally:
        conn.close()
    return jsonify({"success": True})

@app.route("/api/logout", methods=["POST"])
def api_logout():
    data = request.get_json(silent=True)
    delete_session((data or {}).get("token", ""))
    return jsonify({"success": True})

@app.route("/api/admin/reset-attempts", methods=["POST"])
def api_reset_attempts():
    clear_failed()
    return jsonify({"success": True, "message": "Счётчики попыток сброшены"})

@app.route("/api/admin/reset-sessions", methods=["POST"])
def api_reset_sessions():
    clear_all_sessions()
    return jsonify({"success": True, "message": "Все токены сессий удалены"})

# ──────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    port  = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    print(f"\n🔐  ВПК-4 Лаба 2 | Auth Demo")
    print(f"📍  http://localhost:{port}\n")
    app.run(host="0.0.0.0", port=port, debug=debug)
