"""Fixed isolated child bootstrap. Never import this module in the parent."""
import ast
import builtins
import importlib
import json
import sys
import types

# Kept identical to codecheck.ALLOWED_IMPORTS; -I -S cannot import Atlas/dependencies.
ALLOWED = ('json re math datetime dataclasses typing itertools functools collections '
           'string textwrap decimal statistics base64 hashlib urllib.parse csv').split()


class Imports(ast.NodeTransformer):
    """Resolve imports before lockdown, without exposing an import builtin."""
    def visit_Import(self, node):
        out = []
        for alias in node.names:
            if alias.name not in ALLOWED:
                raise PermissionError('import refused')
            name = alias.asname or alias.name.split('.')[0]
            key = alias.name if alias.asname else alias.name.split('.')[0]
            out.append(ast.Assign([ast.Name(name, ast.Store())],
                                  ast.Subscript(ast.Name('_modules', ast.Load()), ast.Constant(key), ast.Load())))
        return out

    def visit_ImportFrom(self, node):
        if node.level or node.module not in ALLOWED:
            raise PermissionError('import refused')
        if any(a.name == '*' for a in node.names):
            raise PermissionError('star import refused')
        return [ast.Assign([ast.Name(a.asname or a.name, ast.Store())], ast.Attribute(
            ast.Subscript(ast.Name('_modules', ast.Load()), ast.Constant(node.module), ast.Load()),
            a.name, ast.Load())) for a in node.names]


class Endpoint:
    def __init__(self, call, prefix):
        self.call, self.prefix = call, prefix

    def get(self, url):
        return self.call('http.get', {'url': url})

    def post(self, url, data=''):
        return self.call('http.post', {'url': url, 'data': data})

    def read(self, path):
        return self.call('fs.read', {'path': path})

    def write(self, path, content, overwrite=False):
        return self.call('fs.write', {'path': path, 'content': content, 'overwrite': overwrite})

    def list(self, path='.'):
        return self.call('fs.list', {'path': path})

    def run(self, argv):
        return self.call('shell.run', {'argv': argv})


class Context:
    def __init__(self, incoming, outgoing):
        self.incoming, self.outgoing = incoming, outgoing
        self.http = Endpoint(self.call, 'http')
        self.fs = Endpoint(self.call, 'fs')
        self.shell = Endpoint(self.call, 'shell')

    def send(self, message):
        self.outgoing.write(json.dumps(message, ensure_ascii=True) + '\n')
        self.outgoing.flush()

    def call(self, op, args):
        self.send({'op': op, 'args': args})
        reply = json.loads(self.incoming.readline())
        return reply['result']

    def log(self, text):
        return self.call('log', {'text': text})


def main():
    # Locals survive tool mutations of the shared builtins module. Frame access
    # that could reach these references is refused by the audit hook.
    error_base, type_of = BaseException, type
    incoming, outgoing = sys.stdin, sys.stdout
    incoming.reconfigure(encoding='utf-8', newline='\n')
    outgoing.reconfigure(encoding='utf-8', newline='\n')
    sys.stderr.reconfigure(encoding='utf-8', newline='\n')
    ctx = Context(incoming, outgoing)
    try:
        modules = {name: importlib.import_module(name) for name in ALLOWED}
        modules['urllib'] = sys.modules['urllib']
        # Warm lazy pure-module state before denying all audit events.
        modules['decimal'].Decimal('1.0')
        if sys.platform != 'win32':
            import resource as limits
        ctx.send({'ready': True})
        message = json.loads(incoming.readline())
        if sys.platform == 'darwin':
            # Parent measured only the fixed runtime's reserved virtual space.
            # 512 MB of further allocations are permitted, independent of RSS.
            ceiling = message['memory_ceiling']
            limits.setrlimit(limits.RLIMIT_AS, (ceiling, ceiling))
        tree = ast.fix_missing_locations(Imports().visit(ast.parse(message['source'])))
        code = compile(tree, '<tool>', 'exec')
        excluded = {'open', '__import__', 'eval', 'exec', 'compile', 'breakpoint', 'input',
                    'help', 'globals', 'locals', 'vars', 'memoryview', 'exit', 'quit'}
        safe = {name: value for name, value in vars(builtins).items()
                if not name.startswith('_') and name not in excluded}
        safe['__build_class__'] = builtins.__build_class__
        namespace = {'__builtins__': safe, '__name__': 'reviewed_tool', '_modules': modules}
        # FunctionType executes a precompiled module code object by calling it.
        # Construct it before lockdown: no exception for exec is needed in the hook.
        start = types.FunctionType(code, namespace)
        # No allowed audit events. Capture the exception class in a default: tool
        # reflection can mutate module globals, but cannot weaken this hook that way.
        def deny(event, args, error=BaseException):
            if event not in ():
                raise error('direct access refused')
        sys.addaudithook(deny)
        start()
        result = namespace['run'](ctx, **message['args'])
        if not isinstance(result, str):
            raise TypeError('tool result must be text')
        ctx.send({'result': result})
    except error_base as exc:
        # Never stringify the exception or its traceback; both may contain secrets.
        try:
            ctx.send({'error': {'id': 'child', 'type': type_of(exc).__name__}})
        except error_base:
            # A closed/broken pipe must not trigger Python's automatic traceback.
            pass


if __name__ == '__main__':
    main()
