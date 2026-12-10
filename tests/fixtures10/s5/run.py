from flask import Flask
app = Flask(__name__, template_folder=tpl('x'), static_folder=None)

@app.route('/x')
def x():
    return ''
