"""Flask example with multiple security issues"""
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)

# AA002: Wildcard CORS
CORS(app, origins="*")


# AA001: Missing authentication
@app.route('/api/users', methods=['GET'])
def get_users():
    # AA006: Missing input validation
    data = request.json
    
    # AA005: SQL injection via f-string
    user_id = data.get('id')
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    
    # AA007: Sensitive data in response
    return jsonify({
        'username': 'john',
        'password': 'secret123',
        'api_token': 'xyz789'
    })


# AA001: Missing authentication on POST endpoint
@app.post('/api/data')
def create_data():
    # AA006: Using request data without validation
    data = request.form
    return jsonify({'status': 'ok'})


@app.errorhandler(Exception)
def handle_error(e):
    # AA009: Verbose error response
    return jsonify({'error': str(e), 'type': type(e).__name__}), 500


if __name__ == '__main__':
    # AA003: Debug mode enabled
    app.run(debug=True)
