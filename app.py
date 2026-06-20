import json
import os
import hashlib
import secrets
import time
from functools import wraps
from flask import Flask, render_template, request, jsonify, session, redirect, url_for

app = Flask(__name__)

# --- Config ---
app.config['SESSION_COOKIE_NAME'] = 'hiven-link-manager'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = 86400 * 7  # 7 dias

# Secret key persistente (gera uma vez e salva em arquivo)
SECRET_KEY_FILE = os.path.join(os.path.dirname(__file__), 'data', '.secret_key')

def get_secret_key():
    if os.environ.get('FLASK_SECRET_KEY'):
        return os.environ['FLASK_SECRET_KEY']
    if os.path.exists(SECRET_KEY_FILE):
        with open(SECRET_KEY_FILE, 'r') as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    os.makedirs(os.path.dirname(SECRET_KEY_FILE), exist_ok=True)
    with open(SECRET_KEY_FILE, 'w') as f:
        f.write(key)
    return key

app.config['SECRET_KEY'] = get_secret_key()

DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')
LINKS_FILE = os.path.join(DATA_DIR, 'links.json')
EMAILS_FILE = os.path.join(DATA_DIR, 'emails.json')
AUTH_FILE = os.path.join(DATA_DIR, 'auth.json')

# --- Rate Limiting (in-memory) ---
login_attempts = {}
RATE_LIMIT = 5          # max tentativas
RATE_WINDOW = 300       # janela de 5 min (segundos)

def check_rate_limit(ip):
    now = time.time()
    if ip not in login_attempts:
        login_attempts[ip] = []
    # Limpa tentativas fora da janela
    login_attempts[ip] = [t for t in login_attempts[ip] if now - t < RATE_WINDOW]
    if len(login_attempts[ip]) >= RATE_LIMIT:
        return False
    return True

def record_login_attempt(ip):
    login_attempts.setdefault(ip, []).append(time.time())

def clear_login_attempts(ip):
    login_attempts.pop(ip, None)

# --- Helpers ---
def load_json(path, default=None):
    if default is None:
        default = []
    if os.path.exists(path):
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    return default

def save_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

def load_auth(): return load_json(AUTH_FILE, {})
def save_auth(auth): save_json(AUTH_FILE, auth)
def load_links(): return load_json(LINKS_FILE, [])
def save_links(links): save_json(LINKS_FILE, links)
def load_emails(): return load_json(EMAILS_FILE, [])
def save_emails(emails): save_json(EMAILS_FILE, emails)

def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000)
    return f"{salt}:{hashed.hex()}"

def verify_password(password, stored):
    salt, hash_hex = stored.split(':')
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000).hex() == hash_hex

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('authenticated'):
            return jsonify({'error': 'Não autorizado'}), 401
        return f(*args, **kwargs)
    return decorated

def next_id(items):
    return max([i['id'] for i in items], default=0) + 1

def get_client_ip():
    return request.headers.get('X-Forwarded-For', request.remote_addr)

# --- HTTPS Redirect ---
@app.before_request
def enforce_https():
    if not request.is_secure and os.environ.get('ENFORCE_HTTPS', '0') == '1':
        url = request.url.replace('http://', 'https://', 1)
        return redirect(url, code=301)

# --- Security Headers ---
@app.after_request
def set_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    if os.environ.get('ENFORCE_HTTPS', '0') == '1':
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response

# --- Auth ---
FIXED_PASSWORD_HASH = hash_password('hiven123')

@app.route('/api/login', methods=['POST'])
def api_login():
    ip = get_client_ip()

    if not check_rate_limit(ip):
        retry_after = RATE_WINDOW - (time.time() - login_attempts[ip][0])
        return jsonify({'error': f'Muitas tentativas. Tente em {int(retry_after/60)} min'}), 429

    data = request.get_json()
    if not data or not data.get('password'):
        return jsonify({'error': 'Senha obrigatória'}), 400

    if verify_password(data['password'], FIXED_PASSWORD_HASH):
        clear_login_attempts(ip)
        session['authenticated'] = True
        session.permanent = True
        return jsonify({'success': True})

    record_login_attempt(ip)
    remaining = RATE_LIMIT - len(login_attempts.get(ip, []))
    return jsonify({'error': f'Senha incorreta. {remaining} tentativas restantes'}), 401

@app.route('/api/logout', methods=['POST'])
def api_logout():
    session.clear()
    return jsonify({'success': True})

@app.route('/api/auth/check')
def auth_check():
    return jsonify({
        'configured': True,
        'authenticated': session.get('authenticated', False)
    })

# --- Links (nested) ---
@app.route('/api/links', methods=['GET'])
@login_required
def get_links():
    return jsonify(load_links())

@app.route('/api/links', methods=['POST'])
@login_required
def add_link():
    data = request.get_json()
    if not data or not data.get('title'):
        return jsonify({'error': 'Título obrigatório'}), 400
    links = load_links()
    link = {
        'id': next_id(links),
        'title': data['title'].strip(),
        'url': data.get('url', '').strip(),
        'description': data.get('description', '').strip(),
        'icon': data.get('icon', 'link'),
        'color': data.get('color', '#E11D48'),
        'parentId': data.get('parentId', None),
        'children': []
    }
    if link['parentId']:
        try:
            link['parentId'] = int(link['parentId'])
        except (ValueError, TypeError):
            link['parentId'] = None
    if link['parentId']:
        parent = find_link(links, link['parentId'])
        if not parent:
            return jsonify({'error': 'Pai não encontrado'}), 404
        parent.setdefault('children', []).append(link['id'])
    links.append(link)
    save_links(links)
    return jsonify(link), 201

@app.route('/api/links/<int:link_id>', methods=['PUT'])
@login_required
def update_link(link_id):
    data = request.get_json()
    links = load_links()
    link = find_link(links, link_id)
    if not link:
        return jsonify({'error': 'Não encontrado'}), 404
    old_parent = link.get('parentId')
    new_parent = data.get('parentId', old_parent)
    if new_parent:
        try:
            new_parent = int(new_parent)
        except (ValueError, TypeError):
            new_parent = None
    if old_parent:
        try:
            old_parent = int(old_parent)
        except (ValueError, TypeError):
            old_parent = None
    for k in ['title', 'url', 'description', 'icon', 'color']:
        if k in data:
            link[k] = data[k].strip() if isinstance(data[k], str) else data[k]
    link['parentId'] = new_parent
    if old_parent != new_parent:
        old_p = find_link(links, old_parent) if old_parent else None
        if old_p and 'children' in old_p:
            old_p['children'] = [c for c in old_p['children'] if c != link_id]
        new_p = find_link(links, new_parent) if new_parent else None
        if new_p:
            new_p.setdefault('children', []).append(link_id)
    save_links(links)
    return jsonify(link)

@app.route('/api/links/<int:link_id>', methods=['DELETE'])
@login_required
def delete_link(link_id):
    links = load_links()
    link = find_link(links, link_id)
    if not link:
        return jsonify({'error': 'Não encontrado'}), 404
    if link.get('parentId'):
        parent = find_link(links, link['parentId'])
        if parent and 'children' in parent:
            parent['children'] = [c for c in parent['children'] if c != link_id]
    def delete_recursive(lid):
        child = find_link(links, lid)
        if child:
            for cid in child.get('children', []):
                delete_recursive(cid)
            links.remove(child)
    for cid in link.get('children', []):
        delete_recursive(cid)
    links.remove(link)
    save_links(links)
    return jsonify({'success': True})

def find_link(links, lid):
    for l in links:
        if l['id'] == lid:
            return l
    return None

# --- Emails ---
@app.route('/api/emails', methods=['GET'])
@login_required
def get_emails():
    return jsonify(load_emails())

@app.route('/api/emails', methods=['POST'])
@login_required
def add_email():
    data = request.get_json()
    if not data or not data.get('email'):
        return jsonify({'error': 'Email obrigatório'}), 400
    emails = load_emails()
    entry = {
        'id': next_id(emails),
        'name': data.get('name', '').strip(),
        'email': data['email'].strip(),
        'role': data.get('role', '').strip(),
        'color': data.get('color', '#E11D48')
    }
    emails.append(entry)
    save_emails(emails)
    return jsonify(entry), 201

@app.route('/api/emails/<int:email_id>', methods=['PUT'])
@login_required
def update_email(email_id):
    data = request.get_json()
    emails = load_emails()
    for e in emails:
        if e['id'] == email_id:
            e['name'] = data.get('name', e['name']).strip()
            e['email'] = data.get('email', e['email']).strip()
            e['role'] = data.get('role', e.get('role', '')).strip()
            e['color'] = data.get('color', e.get('color', '#E11D48'))
            save_emails(emails)
            return jsonify(e)
    return jsonify({'error': 'Não encontrado'}), 404

@app.route('/api/emails/<int:email_id>', methods=['DELETE'])
@login_required
def delete_email(email_id):
    emails = load_emails()
    emails = [e for e in emails if e['id'] != email_id]
    save_emails(emails)
    return jsonify({'success': True})

@app.route('/', defaults={'path': ''})
@app.route('/<path:path>')
def index(path):
    if path.startswith('api/'):
        return jsonify({'error': 'Not found'}), 404
    return render_template('index.html')

if __name__ == '__main__':
    os.makedirs(DATA_DIR, exist_ok=True)
    app.run(debug=False, host='0.0.0.0', port=5000)
