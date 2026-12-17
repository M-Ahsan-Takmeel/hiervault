import os

from app import create_app

app = create_app()

if __name__ == '__main__':
    # The Werkzeug debugger allows remote code execution, so it is OFF unless asked for AND the
    # app is in vulnerable (demo) mode. Never turn it on with SECURE_MODE=1.
    debug = os.getenv("FLASK_DEBUG") == "1" and not app.config["SECURE_MODE"]
    app.run(debug=debug)
