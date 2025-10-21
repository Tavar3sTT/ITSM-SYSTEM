import sqlite3
import jwt
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, request, jsonify, g
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

# ATENÇÃO: Numa aplicação real, esta chave deve ser secreta e mais complexa.
app.config['SECRET_KEY'] = 'minha-chave-secreta-super-segura-12345'

# --- Configuração da Base de Dados ---
def get_db_connection():
    conn = sqlite3.connect('tickets_auth.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    # Tabela de Utilizadores
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('Administrador', 'Técnico', 'Cliente')),
            telefone TEXT
        )
    ''')
    # Tabela de Tickets com referência ao utilizador
    conn.execute('''
        CREATE TABLE IF NOT EXISTS tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT,
            status TEXT DEFAULT 'Aberto',
            user_id INTEGER NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    ''')
    
    # Adicionar utilizadores de exemplo se não existirem
    # NOTA: As palavras-passe devem ser "hashed" numa aplicação de produção!
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username IN ('admin', 'tecnico1', 'cliente1')")
    if cursor.fetchone() is None:
        conn.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", 
                     ('admin', 'admin123', 'Administrador'))
        conn.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                     ('tecnico1', 'tecnico123', 'Técnico'))
        conn.execute("INSERT INTO users (username, password, role, telefone) VALUES (?, ?, ?, ?)",
                     ('cliente1', 'cliente123', 'Cliente', '912345678'))
                     
    conn.commit()
    conn.close()

# --- Autenticação com JWT ---
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        if 'Authorization' in request.headers:
            token = request.headers['Authorization'].split(" ")[1]

        if not token:
            return jsonify({'message': 'Token em falta!'}), 401

        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            # Anexa os dados do utilizador ao objeto global 'g' da Flask
            g.current_user = {'id': data['id'], 'role': data['role']}
        except jwt.ExpiredSignatureError:
            return jsonify({'message': 'Token expirou!'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'message': 'Token inválido!'}), 401
            
        return f(*args, **kwargs)

    return decorated

@app.route('/login', methods=['POST'])
def login():
    auth = request.get_json()
    if not auth or not auth.get('username') or not auth.get('password'):
        return jsonify({'message': 'Não foi possível verificar'}), 401

    conn = get_db_connection()
    user = conn.execute('SELECT * FROM users WHERE username = ?', (auth['username'],)).fetchone()
    conn.close()

    if not user or user['password'] != auth['password']:
         return jsonify({'message': 'Credenciais inválidas!'}), 401

    token = jwt.encode({
        'id': user['id'],
        'role': user['role'],
        'exp': datetime.utcnow() + timedelta(hours=24)
    }, app.config['SECRET_KEY'], "HS256")

    return jsonify({
        'token': token, 
        'user': {
            'username': user['username'],
            'role': user['role']
        }
    })

# --- Rota de Gestão de Utilizadores ---
@app.route('/users', methods=['POST'])
@token_required
def create_user():
    # Apenas administradores podem criar utilizadores
    if g.current_user['role'] != 'Administrador':
        return jsonify({'message': 'Acesso não autorizado!'}), 403

    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    role = data.get('role')
    telefone = data.get('telefone', None)

    if not all([username, password, role]):
        return jsonify({'message': 'Faltam dados obrigatórios!'}), 400

    if role == 'Cliente' and not telefone:
        return jsonify({'message': 'O telefone é obrigatório para clientes!'}), 400

    try:
        conn = get_db_connection()
        conn.execute(
            'INSERT INTO users (username, password, role, telefone) VALUES (?, ?, ?, ?)',
            (username, password, role, telefone)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({'message': 'O nome de utilizador já existe!'}), 409
    finally:
        conn.close()
        
    return jsonify({'message': 'Utilizador criado com sucesso!'}), 201


# --- Rotas da API de Tickets ---
@app.route('/tickets', methods=['GET'])
@token_required
def get_tickets():
    conn = get_db_connection()
    user = g.current_user

    if user['role'] in ['Administrador', 'Técnico']:
        # Admin e Técnico vêm todos os tickets
        tickets = conn.execute('SELECT t.*, u.username FROM tickets t JOIN users u ON t.user_id = u.id').fetchall()
    else:
        # Cliente vê apenas os seus tickets
        tickets = conn.execute('SELECT * FROM tickets WHERE user_id = ?', (user['id'],)).fetchall()
        
    conn.close()
    return jsonify([dict(t) for t in tickets])

@app.route('/tickets', methods=['POST'])
@token_required
def create_ticket():
    data = request.get_json()
    user_id = g.current_user['id']
    
    conn = get_db_connection()
    conn.execute(
        'INSERT INTO tickets (title, description, user_id) VALUES (?, ?, ?)',
        (data['title'], data['description'], user_id)
    )
    conn.commit()
    conn.close()
    return jsonify({'message': 'Ticket criado com sucesso!'}), 201

@app.route('/tickets/<int:ticket_id>', methods=['PUT'])
@token_required
def update_ticket(ticket_id):
    # Apenas administradores e técnicos podem mudar o estado
    if g.current_user['role'] not in ['Administrador', 'Técnico']:
        return jsonify({'message': 'Acesso não autorizado!'}), 403

    data = request.get_json()
    conn = get_db_connection()
    conn.execute(
        'UPDATE tickets SET status = ? WHERE id = ?',
        (data['status'], ticket_id)
    )
    conn.commit()
    conn.close()
    return jsonify({'message': 'Estado atualizado com sucesso!'})

if __name__ == '__main__':
    init_db()
    app.run(debug=True)

