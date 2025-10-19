import ast

class Scan4CommandInjection(ast.NodeVisitor):
    def __init__(self):
        self.issues = []

    def visit_Call(self, node):
        # Check for risky functions
        if isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
        elif isinstance(node.func, ast.Name):
            func_name = node.func.id
        else:
            func_name = ""

        risky_funcs = ['system', 'popen', 'call', 'check_output', 'run']
        if func_name in risky_funcs:
            for arg in node.args:
                if isinstance(arg, ast.BinOp) or isinstance(arg, ast.JoinedStr):
                    self.issues.append((node.lineno, func_name, "Potential command injection"))

        self.generic_visit(node)

def scan_file(filename):
    with open(filename, "r") as f:
        tree = ast.parse(f.read(), filename=filename)
    detector = CommandInjectionDetector()
    detector.visit(tree)
    return detector.issues

# Example usage
if __name__ == "__main__":
    issues = scan_file("target_script.py")
    for lineno, func, msg in issues:
        print(f"[Line {lineno}] {func}: {msg}")
