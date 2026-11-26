import ast

def calculate(user_expression):
    # eval is only a variable name here; no dynamic execution occurs.
    eval_mode = True
    return ast.literal_eval(user_expression)
