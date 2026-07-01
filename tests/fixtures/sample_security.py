"""Sample file with security issues for testing."""

import os
import pickle
import subprocess
import yaml


# Hardcoded secrets
API_KEY = "sk-1234567890abcdef"
password = "super_secret_123"
TOKEN = 'ghp_abc123def456'


def unsafe_deserialize(data):
    """Use pickle to deserialize data."""
    return pickle.loads(data)


def unsafe_yaml(content):
    """Use yaml.load without SafeLoader."""
    return yaml.load(content)


def run_command(user_input):
    """Run a command with user input."""
    os.system("echo " + user_input)
    subprocess.call("ls " + user_input, shell=True)


def sql_query(user_id):
    """Execute SQL with string formatting."""
    cursor.execute(f"SELECT * FROM users WHERE id = '{user_id}'")


def unsafe_eval(expression):
    """Evaluate user expression."""
    return eval(expression)


def debug_endpoint():
    """Debug endpoint exposed."""
    pass


@app.route('/debug')
def debug_page():
    return "debug info"
