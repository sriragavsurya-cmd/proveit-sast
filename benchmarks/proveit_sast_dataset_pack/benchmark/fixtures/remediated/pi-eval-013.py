from flask import Flask, request, abort
import ast, operator
app = Flask(__name__)
OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul}

def safe_calculate(source):
    node = ast.parse(source, mode="eval").body
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in OPS:
        return OPS[type(node.op)](safe_calculate(ast.unparse(node.left)), safe_calculate(ast.unparse(node.right)))
    raise ValueError("unsupported expression")

@app.get("/calculate")
def calculate():
    try:
        return {"result": safe_calculate(request.args.get("expr", "0"))}
    except (ValueError, SyntaxError):
        abort(400)
