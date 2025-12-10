import bcrypt
from flask import Flask, request, jsonify
from models.user import User
from database import db
from flask_login import LoginManager, login_user, current_user, logout_user, login_required

app = Flask(__name__)
app.config['SECRET_KEY'] = "your_secret_key"
app.config['SQLALCHEMY_DATABASE_URI'] = 'mysql+pymysql://root:admin123@127.0.0.1:3306/flask-crud'

login_manager = LoginManager()
db.init_app(app)
login_manager.init_app(app)

login_manager.login_view = "login"

# recuperar usuário pelo ID, função obrigatória do flask-login
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Rota de fazer Login no sistema
@app.route("/login", methods=["POST"])
def login():
    data = request.json
    username = data.get("username")
    password = data.get("password")

    if username and password:
        user = User.query.filter_by(username=username).first() # Buscar usuário no banco de dados

        # Verifica se o usuário existe e se a senha está correta usando bcrypt
        if user and bcrypt.checkpw(str.encode(password), str.encode(user.password)):
            login_user(user)
            print(f"Aqui Está o Resultado, {current_user.is_authenticated}")
            return jsonify({"message": "Credenciais estão ok, você está Logado no Sistema!!!"}), 200

    return jsonify({"message": "Credenciais inválidas"}), 400

# Sair da aplicação, fazer o Logout
@app.route("/logout", methods=["GET"])
def logout():
    if not current_user.is_authenticated:
        return jsonify({"message": "Você já está deslogado do sistema"})
    
    logout_user()
    return jsonify({"message": "Logout, realizado com sucesso"})

#Cadastrar usuário no banco de dados
@app.route("/user", methods=["POST"])
def create_user():
    data = request.json # pegar os dados do corpo da requisição
    username = data.get("username")
    password = data.get("password")    

    # Verificar se os dados são válidos
    if username and password:
        if User.query.filter_by(username=username).first(): # Verificar se o usuário já existe
            return jsonify({"message": "Usuário já existe"}), 400
        
        # Criptografar a senha recebida para comparar com a do banco de dados       
        hashed_password = bcrypt.hashpw(str.encode(password), bcrypt.gensalt())

        new_user = User(username=username, password=hashed_password, role='user')
        db.session.add(new_user)
        db.session.commit()
        return jsonify({"message": "Usuário criado com sucesso"}), 201

    return jsonify({"message": "Dados inválidos"}), 400

# Recuperar o usuário pelo id
@app.route("/user/<int:user_id>", methods=["GET"])
def read_user(user_id):
    # Primeiro verifica se está autenticado
    if not current_user.is_authenticated:
            return jsonify({"message": "Autenticação necessária no sistema"}), 401

    user = User.query.get(user_id)
    if user: 
        return jsonify({"id": user.id, "username": user.username}), 200
    return jsonify({"message": "Usuário não encontrado"}), 404

# Fazer o upgade do dados
@app.route("/user/<int:user_id>", methods=["PUT"])
def update_user(user_id):
    # Primeiro verifica se está autenticado
    if not current_user.is_authenticated:
            return jsonify({"message": "Autenticação necessária no sistema"}), 401

    if user_id != current_user.id and current_user.role == 'user':
        return jsonify({"message": "Permissão negada para atualizar este usuário"}), 403

    data = request.json
    username = data.get("username")
    password = data.get("password")

    user = User.query.get(user_id)
    if user:
        if username:
            user.username = username
        if password:
            user.password = password
        db.session.commit()
        return jsonify({"message": "Usuário atualizado com sucesso"}), 200

    return jsonify({"message": "Usuário não encontrado"}), 404


# Deletar usuário
@app.route("/user/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):
     # 1. Verifica autenticação
    if not current_user.is_authenticated:
        return jsonify({"message": "Autenticação necessária para deletar conta"}), 401
    
    # 2. Impede que qualquer usuário delete a própria conta enquanto logado
    if current_user.id == user_id:
        return jsonify({"message": "Você não pode deletar sua própria conta enquanto está logado"}), 400
    
    # 3. Apenas admins podem deletar outros usuários
    if current_user.role != 'admin':
        return jsonify({"message": "Apenas administradores podem deletar usuários"}), 403

    # 4. Busca e deleta o usuário
    user = User.query.get(user_id)
    if user:
        db.session.delete(user)
        db.session.commit()
        return jsonify({"message": f"Usuário {user.username}, deletado com sucesso"}), 200

    return jsonify({"message": "Usuário não encontrado"}), 404

if __name__ == "__main__":
    app.run(debug=True)