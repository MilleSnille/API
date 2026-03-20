from flask import Flask, request, jsonify
from flask_cors import CORS
import os
import mysql.connector 
from mysql.connector import Error   
from werkzeug.security import generate_password_hash, check_password_hash
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from datetime import timedelta

app = Flask(__name__)

app.config['JWT_SECRET_KEY'] = 'your_jwt_secret_key' 
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(minutes=15)
jwt = JWTManager(app) 

db_config = {
    'host': 'localhost',
    'user': 'root',
    'password': '',
    'database': 'users' 
} 

def get_db_connection():
    """Get a database connection"""
    try:
        connection = mysql.connector.connect(**db_config)
        return connection
    except Error as e:
        print(f"Error connecting to MySQL: {e}")
        return None 

@app.route('/')
def index():
    return """
    <h1>Välkommen till min API!</h1>
    <h2>ROUTES: </h2>
    <ul>
        <li> GET /users - hämta alla users - kräver inloggning (token)</li>
        <li> GET /users/&lt;id&gt; - hämta user med id - kräver inloggning (token)</li>
        <li> POST /users - skapa en user - kräver inloggning (token)</li>
        <li> POST /login - logga in och få en token </li>
        <li> POST /register - registrera en ny user </li>
        <li> PUT /users/&lt;id&gt; - uppdatera user med id - kräver inloggning (token)</li>
        <li> GET /protected - skyddad route - kräver inloggning (token)</li>
    </ul>
    """
@app.route('/users', methods=['GET'])
@jwt_required()
def get_users():
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    sql_text = "SELECT id, username, name, email FROM users"
    cursor.execute(sql_text)
    users = cursor.fetchall()
    if not users: # saknades personen i databasen?
        return jsonify({'error': 'User not found'}), 404

    return jsonify(users)

@app.route('/users', methods=['POST'])
@jwt_required()
def create_user():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    name = data.get('name')
    email = data.get('email')

    if not username or not password:
        return jsonify({'error': 'Username and password are required'}), 400

    hashed_password = generate_password_hash(password)

    connection = get_db_connection()
    cursor = connection.cursor()
    sql = "INSERT INTO users (username, password, name, email) VALUES (%s, %s, %s, %s)"
    cursor.execute(sql, (username, hashed_password, name, email))
    connection.commit()

    new_user_id = cursor.lastrowid

    cursor.close()
    connection.close()

    new_user = {
        "id": new_user_id,
        "username": username,
        "name": name,
        "email": email
    }

    return jsonify(new_user), 201

@app.route('/users/<int:user_id>', methods=['GET'])
@jwt_required()
def get_user(user_id):
    """Get a specific user by ID"""
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    sql = "SELECT id, username, name, email FROM users WHERE id = %s"
    cursor.execute(sql, (user_id,))
    user = cursor.fetchone()
    cursor.close()
    connection.close()
    
    if user:
        return jsonify(user)
    else:
        return jsonify({"error": "User not found"}), 404
    
@app.route('/users/<int:user_id>', methods=['PUT'])
@jwt_required()
def update_user(user_id):
    # Hämta data från request body
    data = request.get_json(silent=True)

    username = data.get('username')
    password = data.get('password')
    name = data.get('name') 
    email = data.get('email')

    # Hasha lösenord om det skickas
    if password:
        password = generate_password_hash(password)

    # Skapa databaskoppling
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)

    # Uppdatera databasen
    sql = """UPDATE users SET username = %s, password = %s, name = %s, email = %s WHERE id = %s"""
    cursor.execute(sql, (username, password, name, email, user_id))
    con.commit()

    cursor.close()
    con.close()

    # Skapa objektet som ska returneras
    updated_user = {
        "id": user_id,
        "username": username,
        "name": name,
        "email": email
    }

    return jsonify(updated_user), 200

@app.route('/login', methods=['POST'])
def login():
     
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
   
    connection = get_db_connection()
       
    cursor = connection.cursor(dictionary=True)
    sql = "SELECT * FROM users WHERE username = %s"
    cursor.execute(sql, (username,))
    user = cursor.fetchone()

    if not user or not check_password_hash(user['password'], password):
        return jsonify({'error': 'Invalid username or password'}), 401
    
    if 'password' in user: # ta bort password innan vi skickar tillbaka user info
        del user['password']
    
    access_token = create_access_token(identity=username)

    return jsonify(access_token=access_token), 200

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    name = data.get('name')  
    email = data.get('email')  

    if not username or not password:
        return jsonify({'error': 'Username and password are required'}), 400

    # Hasha lösenordet
    hashed_password = generate_password_hash(password)

    connection = get_db_connection()
    if not connection:
        return jsonify({'error': 'Database connection failed'}), 500

    try:
        cursor = connection.cursor()

        # Kontrollera om användaren redan finns
        sql_check = "SELECT id FROM users WHERE username = %s"
        cursor.execute(sql_check, (username,))
        if cursor.fetchone():
            return jsonify({'error': 'User already exists'}), 409

        # Skapa ny användare
        sql_insert = "INSERT INTO users (username, password, name, email) VALUES (%s, %s, %s, %s)"
        cursor.execute(sql_insert, (username, hashed_password, name, email))
        connection.commit()

        # Hämta id för den nya användaren
        new_user_id = cursor.lastrowid

        # Skapa objekt att returnera (utan lösenord)
        new_user = {
            "id": new_user_id,
            "username": username,
            "name": name,
            "email": email
        }

        return jsonify(new_user), 201

    except Error as e:
        print(f"Database error: {e}")
        return jsonify({'error': 'Failed to create user'}), 500

    finally:
        if connection:
            connection.close()

@app.route('/protected', methods=['GET'])
@jwt_required()
def protected():
    current_user = get_jwt_identity()
    return jsonify(logged_in_as=current_user), 200

if __name__ == "__main__": 
    app.run(debug=True, port=3000)  