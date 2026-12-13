"""Run a trusted Python fixture in a child process with a restricted language subset.

The AST and audit-hook checks are guardrails during testing. Host isolation and
resource limits for untrusted code must be supplied outside this interpreter.
"""
import ast
import builtins
import io
import json
import math
import sys
import types
import unittest

ALLOWED_NODES = {
    "Module", "Expr", "Constant", "Name", "Load", "Store", "Assign", "AnnAssign",
    "AugAssign", "FunctionDef", "arguments", "arg", "Return", "ClassDef", "Pass",
    "If", "IfExp", "For", "While", "Break", "Continue", "Assert", "Raise",
    "Try", "ExceptHandler", "With", "withitem", "Import", "ImportFrom", "alias",
    "Call", "keyword", "Attribute", "Subscript", "Slice", "List", "Tuple", "Dict",
    "Set", "ListComp", "SetComp", "DictComp", "GeneratorExp", "comprehension",
    "BinOp", "UnaryOp", "BoolOp", "Compare", "JoinedStr", "FormattedValue",
    "Add", "Sub", "Mult", "Div", "FloorDiv", "Mod", "Pow", "USub", "UAdd", "Not",
    "And", "Or", "Eq", "NotEq", "Lt", "LtE", "Gt", "GtE", "Is", "IsNot", "In", "NotIn",
}
BUILTIN_NAMES = (
    "abs all any bool dict enumerate filter float int isinstance issubclass len list map "
    "max min next print range repr reversed round set sorted str sum tuple zip "
    "Exception ValueError TypeError AssertionError ZeroDivisionError IndexError KeyError"
).split()
BLOCKED_NAMES = {"eval", "exec", "compile", "open", "input", "globals", "locals", "vars",
                 "getattr", "setattr", "delattr", "type", "object", "help", "breakpoint",
                 "exit", "quit", "memoryview", "super"}


def validate(source, name="script.py"):
    tree = ast.parse(source, filename=name)
    for node in ast.walk(tree):
        if type(node).__name__ not in ALLOWED_NODES:
            raise ValueError(f"Unsupported Python syntax: {type(node).__name__}")
        if isinstance(node, ast.Name):
            if node.id in BLOCKED_NAMES or (node.id.startswith("_") and node.id != "__name__"):
                raise ValueError(f"Python name is unavailable: {node.id}")
        if isinstance(node, ast.Attribute):
            if node.attr.startswith("_") or node.attr in {"mro", "format", "format_map"}:
                raise ValueError("Private/reflection attributes are unavailable.")
            if isinstance(node.ctx, ast.Store) and not (
                    isinstance(node.value, ast.Name) and node.value.id == "self"):
                raise ValueError("Only test-instance attribute assignment is supported.")
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            if node.name.startswith("_") or node.decorator_list:
                raise ValueError("Private definitions and decorators are unavailable.")
        if isinstance(node, ast.ClassDef):
            if node.keywords or len(node.bases) != 1 or ast.unparse(node.bases[0]) not in {
                    "unittest.TestCase", "TestCase"}:
                raise ValueError("Only unittest.TestCase subclasses are supported.")
        if isinstance(node, ast.arg) and node.arg.startswith("_"):
            raise ValueError("Private argument names are unavailable.")
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [alias.name for alias in node.names] if isinstance(node, ast.Import) else [node.module]
            if getattr(node, "level", 0) or any(not n or "." in n or n.startswith("_") for n in names):
                raise ValueError("Only explicit top-level approved imports are supported.")
            if any(alias.name.startswith("_") or alias.name == "*" or
                   (alias.asname and alias.asname.startswith("_")) for alias in node.names):
                raise ValueError("Private/wildcard imports are unavailable.")
    return tree


def run(payload):
    sources = payload["sources"]
    trees = {name: validate(source, name + ".py") for name, source in sources.items()}
    compiled = {name: compile(tree, name + ".py", "exec") for name, tree in trees.items()}
    loaded = {}
    approved = {
        "math": types.SimpleNamespace(**{name: getattr(math, name) for name in dir(math) if not name.startswith("_")}),
        "json": types.SimpleNamespace(loads=json.loads, dumps=json.dumps),
        "unittest": types.SimpleNamespace(TestCase=unittest.TestCase, main=lambda: None),
    }

    def load(name):
        if name in loaded:
            return loaded[name]
        if name not in compiled:
            raise ValueError(f"Import is unavailable: {name}")
        module = types.ModuleType(name)
        module.__dict__.update({"__builtins__": safe_builtins, "__name__": name})
        loaded[name] = module
        exec(compiled[name], module.__dict__)
        return module

    def safe_import(name, globals=None, locals=None, fromlist=(), level=0):
        if level or "." in name:
            raise ValueError("Relative/package imports are unavailable.")
        return approved[name] if name in approved else load(name)

    safe_builtins = {name: getattr(builtins, name) for name in BUILTIN_NAMES}
    safe_builtins.update({"__build_class__": builtins.__build_class__, "__import__": safe_import})

    # Compile first, then prohibit host effects even from exposed library helpers.
    def audit(event, args):
        if event == "exec" and any(args[0] is code for code in compiled.values()):
            return
        if event in {"sys._getframe", "object.__getattr__"}:
            return  # unittest traceback rendering; private access is rejected by AST.
        raise PermissionError("Worker operation blocked: " + event)

    sys.addaudithook(audit)
    if payload["mode"] == "tests":
        class SafeResult(unittest.TextTestResult):
            def _exc_info_to_string(self, err, test):
                return f"{err[0].__name__}: {err[1]}\n"

        suite = unittest.TestSuite()
        for name in payload["tests"]:
            suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(load(name)))
        result = unittest.TextTestRunner(verbosity=2, resultclass=SafeResult).run(suite)
        print(json.dumps({"tests_run": result.testsRun, "passed": result.wasSuccessful()}))
        return 0 if result.wasSuccessful() and result.testsRun > 0 else 1
    entry = payload["entry"]
    module = types.ModuleType("__main__")
    module.__dict__.update({"__builtins__": safe_builtins, "__name__": "__main__"})
    exec(compiled[entry], module.__dict__)
    return 0


if __name__ == "__main__":
    try:
        payload = json.loads(sys.stdin.buffer.read(512001).decode("utf-8"))
        result_code = run(payload)
    except BaseException as exc:
        print(f"Constrained Python stopped: {type(exc).__name__}: {exc}", file=sys.stderr)
        result_code = 1
    sys.exit(result_code)
