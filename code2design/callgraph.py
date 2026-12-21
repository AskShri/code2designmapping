"""Class index and function-level call graph (JavaScript/TypeScript, Python, Go, Java, C#).

ClassIndex records classes, their bases and typed fields (constructor-injected services, repositories).
CallGraph keys functions by (file, qualified name) -- "Class.method" inside a class, "<module>" for
module-level code -- and resolves calls through import bindings, re-exports, typed fields
(`this.userService.find()`), interface implementations, Go import paths and same-package lookup.
Detectors can add edges the syntax does not show (dependency injection hooks) as `call_edge` facts.
"""
import os, re
from collections import deque
from .index import walk, JS_LANGS

CLASS_TYPES = {
    "javascript": ("class_declaration", "class"), "typescript": ("class_declaration", "class", "abstract_class_declaration", "interface_declaration"),
    "tsx": ("class_declaration", "class", "abstract_class_declaration", "interface_declaration"),
    "python": ("class_definition",),
    "java": ("class_declaration", "interface_declaration", "record_declaration", "enum_declaration"),
    "c_sharp": ("class_declaration", "interface_declaration", "record_declaration", "struct_declaration"),
    "go": (),
}
FUNC_TYPES = {
    "javascript": ("function_declaration", "function_expression", "arrow_function", "method_definition", "generator_function_declaration", "function"),
    "python": ("function_definition", "lambda"),
    "go": ("function_declaration", "method_declaration", "func_literal"),
    "java": ("method_declaration", "constructor_declaration", "lambda_expression"),
    "c_sharp": ("method_declaration", "constructor_declaration", "local_function_statement", "lambda_expression"),
}
FUNC_TYPES["typescript"] = FUNC_TYPES["tsx"] = FUNC_TYPES["javascript"]
CALL_TYPES = ("call_expression", "call", "method_invocation", "invocation_expression", "object_creation_expression", "new_expression")
_FIELD_RX = {
    "typescript": re.compile(r"(?:private|public|protected|readonly)\s+(?:readonly\s+)?(\w+)\s*[?!]?\s*:\s*([\w.]+)(?:<\s*([\w.]+)[^>]*>)?"),
    "java": re.compile(r"(?:^|[;{}(,]|\n)\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:private|protected|public)?\s*(?:static\s+)?(?:final\s+)?([A-Z][\w.]*)(?:<\s*([\w.]+)[^>]*>)?\s+(\w+)\s*(?=[;=,)])"),
    "c_sharp": re.compile(r"(?:^|[;{}(,]|\n)\s*(?:\[[^\]]*\]\s*)*(?:private|protected|public|internal)?\s*(?:static\s+)?(?:readonly\s+)?([A-Z][\w.]*)(?:<\s*([\w.]+)[^>]*>)?\??\s+(\w+)\s*(?=[;=,){])"),
}
_FIELD_RX["tsx"] = _FIELD_RX["javascript"] = _FIELD_RX["typescript"]


def _split_bases(header):
    """'extends A<B> implements C, D' or ': A<B>, C' -> [(name, first generic arg or None), ...]."""
    out = []
    header = re.sub(r"\bwhere\b.*$", "", header, flags=re.S)
    for m in re.finditer(r"([A-Za-z_][\w.]*)\s*(?:<\s*([\w.]+)[^>]*>)?", header):
        if m.group(1) in ("extends", "implements", "class", "interface", "record", "struct", "public", "private", "protected", "internal", "abstract", "final", "static", "sealed", "partial", "export", "default", "permits"):
            continue
        out.append((m.group(1).split(".")[-1], m.group(2).split(".")[-1] if m.group(2) else None))
    return out


GO_EXTERNAL = ("<external>", None)     # a Go type declared outside the repository: no callee in the graph


def _go_type(sf, node):
    """Go type node -> (package alias or None, type name); pointers, parentheses and generic arguments are
    stripped. Slices, maps, channels and function types have no methods of their own: None."""
    while node is not None and node.type in ("pointer_type", "parenthesized_type", "generic_type"):
        node = node.child_by_field_name("type") if node.type == "generic_type" else (node.named_children[0] if node.named_children else None)
    if node is None:
        return None
    if node.type == "qualified_type":
        pkg = next((c for c in node.named_children if c.type == "package_identifier"), None)
        nm = node.child_by_field_name("name")
        return (sf.node_text(pkg) if pkg is not None else None, sf.node_text(nm)) if nm is not None else None
    if node.type == "type_identifier":
        return (None, sf.node_text(node))
    return None


def _go_value_spec(sf, node):
    """What a Go expression tells about its type: ("type", pkg, T) for `T{}` / `&pkg.T{}` / `x.(T)`,
    ("call", pkg, F) for `F(...)` / `pkg.F(...)` (the callee's declared result type decides), else None."""
    if node is None:
        return None
    if node.type == "unary_expression" and node.child_by_field_name("operand") is not None:
        node = node.child_by_field_name("operand")
    if node.type in ("composite_literal", "type_assertion_expression"):
        t = _go_type(sf, node.child_by_field_name("type"))
        return ("type",) + t if t else None
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
        if fn is not None and fn.type == "identifier" and sf.node_text(fn) == "new":     # new(T)
            args = node.child_by_field_name("arguments")
            t = _go_type(sf, args.named_children[0]) if args is not None and args.named_children else None
            return ("type",) + t if t else None
        if fn is not None and fn.type == "identifier":
            return ("call", None, sf.node_text(fn))
        if fn is not None and fn.type == "selector_expression":
            op, fld = fn.child_by_field_name("operand"), fn.child_by_field_name("field")
            if op is not None and op.type == "identifier" and fld is not None and sf.node_text(op) in sf.go_imports:
                return ("call", sf.node_text(op), sf.node_text(fld))
    return None


class ClassIndex:
    def __init__(self, idx):
        self.idx = idx
        self.classes = {}    # (file, cls) -> dict(start, end, bases=[(name, generic)], decorators text before it)
        self.fields = {}     # (file, cls) -> {field: (type, generic)}
        self.impls = {}      # base type name -> sorted [(file, cls)]
        self.new_fields = {} # (file, cls) -> {field: constructor text} for fields assigned `new X()` / `X()` (JS/TS, Python)
        self._spans = {}     # file -> [(start, end, cls)] innermost-first
        for sf in idx.files.values():
            self._collect(sf)
        for k in self.impls:
            self.impls[k] = sorted(set(self.impls[k]))

    def _collect(self, sf):
        spans = []
        for n in walk(sf.tree.root_node):
            if n.type not in CLASS_TYPES.get(sf.lang, ()):
                continue
            nm = n.child_by_field_name("name")
            body = n.child_by_field_name("body")
            if nm is None:
                continue
            cls = sf.node_text(nm)
            head_end = body.start_byte if body is not None else n.end_byte
            header = sf.bytes[nm.end_byte:head_end].decode("utf-8", errors="replace")
            if sf.lang == "python":
                sup = n.child_by_field_name("superclasses")
                header = sf.node_text(sup) if sup is not None else ""
            params = ""
            if sf.lang == "c_sharp" and "(" in header.split(":")[0]:   # primary constructor parameters
                params = header[header.index("("):header.index(")") + 1] if ")" in header else ""
                header = header.replace(params, "")
            if sf.lang in ("java",) and header.lstrip().startswith("("):  # record components
                params = header[:header.index(")") + 1] if ")" in header else ""
                header = header.replace(params, "")
            bases = _split_bases(header) if sf.lang != "python" else [(b.strip().split("(")[0].split(".")[-1], None) for b in header.strip("()").split(",") if b.strip() and "=" not in b]
            key = (sf.path, cls)
            self.classes[key] = dict(start=sf.line(n), end=sf.end_line(n), bases=bases, header=header.strip())
            spans.append((sf.line(n), sf.end_line(n), cls))
            for b, _g in bases:
                self.impls.setdefault(b, []).append(key)
            rx = _FIELD_RX.get(sf.lang)
            fields = {}
            if rx is not None:
                text = params + "\n" + sf.node_text(n)
                for m in rx.finditer(text):
                    if sf.lang in JS_LANGS:
                        name, typ, gen = m.group(1), m.group(2), m.group(3)
                    else:
                        typ, gen, name = m.group(1), m.group(2), m.group(3)
                    if typ in ("return", "new", "throw", "else", "var", "await", "yield", "String", "Integer", "Boolean", "Long", "int", "string", "bool"):
                        continue
                    fields.setdefault(name, (typ.split(".")[-1], gen.split(".")[-1] if gen else None))
            self.fields[key] = fields
            # fields that hold an instance created in the class: this.svc = new Svc() / private svc = new Svc() / self.svc = Svc()
            body = sf.node_text(n)
            if sf.lang in JS_LANGS:
                rxs = (r"\bthis\.#?(\w+)\s*=\s*new\s+([A-Za-z_][\w.]*)\s*[(<]",
                       r"(?:private|public|protected|readonly|static)\s+(?:readonly\s+)?#?(\w+)\s*=\s*new\s+([A-Za-z_][\w.]*)\s*[(<]",
                       r"(?:^|\n)\s*#(\w+)\s*=\s*new\s+([A-Za-z_][\w.]*)\s*[(<]")
            elif sf.lang == "python":
                rxs = (r"\bself\.(\w+)\s*=\s*([A-Z][\w]*(?:\.[A-Z]\w*)?|\w+\.[A-Z]\w*)\s*\(",)
            else:
                rxs = ()
            nf = {}
            for rx in rxs:
                for m in re.finditer(rx, body):
                    nf.setdefault(m.group(1), m.group(2))
            self.new_fields[key] = nf
        spans.sort(key=lambda s: (s[1] - s[0], s[0]))
        self._spans[sf.path] = spans

    def class_at(self, file, line):
        for s, e, cls in self._spans.get(file, ()):
            if s <= line <= e:
                return cls
        return None

    def field_type(self, file, cls, name):
        """(type, generic arg) of a field, searching base classes declared in the repo."""
        seen = set()
        todo = [(file, cls)]
        while todo:
            key = todo.pop(0)
            if key in seen or key not in self.classes:
                continue
            seen.add(key)
            hit = self.fields.get(key, {}).get(name) or self.fields.get(key, {}).get("_" + name) or self.fields.get(key, {}).get(name.lstrip("_"))
            if hit:
                return hit
            for b, _g in self.classes[key]["bases"]:
                todo += [k for k in self.classes if k[1] == b]
        return None

    def base_generic(self, file, cls, base_names):
        """First generic argument of a base whose name is in base_names (e.g. JpaRepository<Owner, Integer> -> Owner)."""
        for b, g in self.classes.get((file, cls), {}).get("bases", ()):
            if b in base_names and g:
                return g
        return None


class CallGraph:
    def __init__(self, idx, classes=None, extra_edges=()):
        self.idx = idx
        self.classes = classes or ClassIndex(idx)
        self.nested = {}
        self.functions = {}       # (file, qualname) -> (start_line, end_line)
        self.calls = {}           # key -> set(keys)
        self._spans = {}          # file -> [(start, end, qualname)] innermost-first
        self._by_dir = {}         # (dir, bare name) -> sorted [keys]   (Go / Java / C# package lookup)
        self.parent_fn = {}       # anonymous function key -> key of the function it is written in
        self.reexports = {}       # file -> {exported name: target file | [files]}
        # Go typing: declared types of variables per function, struct fields, interfaces, method sets
        self._go_vars = {}        # (file, qualname | "<module>") -> {var: ("type", pkg, T) | ("call", pkg, F)}
        self._go_results = {}     # (dir, func) -> (file, pkg, T): first declared result type
        self._go_structs = {}     # (dir, T) -> {field: (file, pkg, T2)}; embedded fields under the type name
        self._go_embeds = {}      # (dir, T) -> [field names of embedded types]
        self._go_ifaces = {}      # (dir, T) -> set of method names
        self._go_results = {}; self._go_iface_results = {}
        self._go_methods = {}     # (dir, T) -> {method: key}
        self._go_scope_cache = {}
        self._go_mod_cache = {}
        self._inst = {}           # JS/TS, Python: (file, scope qualname) -> {local: constructor text} for `x = new C()` / `x = C()`
        self._binding_members = {}  # JS: file -> {local: [members]} for `const x = require('./m').a.b`
        for sf in idx.files.values():
            self._collect(sf)
            self._collect_reexports(sf)
        for k in self._by_dir:
            self._by_dir[k] = sorted(set(self._by_dir[k]))
        self._go_funcvars = {}    # (dir, package-level var) -> {function keys assigned to it}
        self._go_collect_funcvars()
        self._go_field_values = None   # (dir, struct T, field) -> {concrete (dir, T) | None (untyped)}, built on first use
        for sf in idx.files.values():
            if sf.lang in JS_LANGS or sf.lang == "python":
                self._collect_instances(sf)
        for sf in idx.files.values():
            self._edges(sf)
        for anon, parent in sorted(self.parent_fn.items()):
            if parent[1] != "<module>" and parent != anon:   # a lambda runs as part of the function it is written in
                self.calls.setdefault(parent, set()).add(anon)
        for file, line, tfile, tsym in sorted(extra_edges):
            if file not in idx.files or tfile not in idx.files:
                continue
            target = self.function_at(tfile, tsym)
            if target:
                caller = self.enclosing(file, line)
                if caller != target:
                    self.calls.setdefault(caller, set()).add(target)

    # ------------------------------------------------------------ collection
    def _raw_name(self, sf, n):
        t = n.type
        if t in ("function_declaration", "generator_function_declaration", "method_definition", "function_definition", "method_declaration", "constructor_declaration", "local_function_statement"):
            nm = n.child_by_field_name("name")
            if nm is not None:
                return sf.node_text(nm)
        p = n.parent
        hops = 0
        while p is not None and p.type in ("arguments", "call_expression", "parenthesized_expression", "await_expression") and hops < 4:
            p = p.parent; hops += 1    # const f = catchAsync(async (req, res) => ...) takes the declarator's name
        if p is None:
            return None
        if p.type == "variable_declarator":
            nm = p.child_by_field_name("name")
            return sf.node_text(nm) if nm is not None and nm.type == "identifier" else None
        if p.type == "assignment_expression":
            left = sf.node_text(p.child_by_field_name("left"))
            if left == "module.exports":
                return "<default>"
            return left.split(".")[-1] if re.match(r"^[\w.]+$", left) else None
        if p.type in ("pair", "public_field_definition", "field_definition", "property_definition"):
            k = p.child_by_field_name("key") or p.child_by_field_name("name") or p.child_by_field_name("property")
            return sf.node_text(k).strip("'\"") if k is not None else None
        if p.type == "export_statement":
            return "<default>"
        if p.type == "assignment" and sf.lang == "python":
            left = p.child_by_field_name("left")
            return sf.node_text(left) if left is not None and left.type == "identifier" else None
        return None

    def _collect(self, sf):
        spans = [(1, len(sf.lines), "<module>")]
        self.functions[(sf.path, "<module>")] = (1, len(sf.lines))
        taken = {}
        parent_span = {}
        ftypes = FUNC_TYPES.get(sf.lang, ())
        d = os.path.dirname(sf.path)
        for n in walk(sf.tree.root_node):
            if n.type not in ftypes or not n.is_named:      # the `function` keyword token is not a function
                continue
            span = (sf.line(n), sf.end_line(n))
            name = self._raw_name(sf, n)
            cls = None
            if sf.lang == "go" and n.type == "method_declaration":
                recv = n.child_by_field_name("receiver")
                m = re.search(r"\*?\s*(\w+)\s*\)?\s*$", sf.node_text(recv).rstrip(")")) if recv is not None else None
                cls = m.group(1) if m else None
            elif name and n.type in ("method_definition", "method_declaration", "constructor_declaration", "function_definition", "public_field_definition") or (name and n.parent is not None and n.parent.type in ("public_field_definition", "field_definition", "property_definition")):
                cls = self.classes.class_at(sf.path, span[0])
                if sf.lang == "python" and cls:
                    # only direct methods of the class, not functions nested in methods
                    p = n.parent
                    while p is not None and p.type in ("block", "decorated_definition"):
                        p = p.parent
                    if p is None or p.type != "class_definition":
                        cls = None
            anon = name is None
            qual = f"<anon:{span[0]}>" if anon else (f"{cls}.{name}" if cls else name)
            if span in taken:
                prev = taken[span]
                if anon or not prev.startswith("<anon"):
                    continue   # same span already has an equal or better name
                del self.functions[(sf.path, prev)]
                spans[:] = [s for s in spans if not (s[0] == span[0] and s[1] == span[1] and s[2] == prev)]
            if (sf.path, qual) in self.functions:
                qual = f"{qual}#{sum(1 for k in self.functions if k[0] == sf.path and k[1].split('#')[0] == qual) + 1}"
            self.functions[(sf.path, qual)] = span
            taken[span] = qual
            if not anon and sf.lang in ("javascript", "typescript", "tsx"):
                # `feed: { get() {} }` in an exported object: addressable as feed.get
                p, path = n.parent, []
                while p is not None and p.type in ("object", "pair", "parenthesized_expression"):
                    if p.type == "pair":
                        kn = p.child_by_field_name("key")
                        if kn is not None and p.child_by_field_name("value") is not n:
                            path.insert(0, sf.node_text(kn).strip("'\""))
                    p = p.parent
                if path:
                    self.nested.setdefault((sf.path, ".".join(path + [name])), (sf.path, qual))
            if anon:
                p = n.parent
                while p is not None and (p.type not in ftypes or not p.is_named):
                    p = p.parent
                parent_span[qual] = (sf.line(p), sf.end_line(p)) if p is not None else None
            spans.append((span[0], span[1], qual))
            if not anon:
                self._by_dir.setdefault((d, name), []).append((sf.path, qual))
            if sf.lang == "go":
                self._go_function(sf, n, (sf.path, qual), cls, name)
        spans.sort(key=lambda s: (s[1] - s[0], s[0]))
        self._spans[sf.path] = spans
        for qual, ps in sorted(parent_span.items()):
            if (sf.path, qual) in self.functions:
                self.parent_fn[(sf.path, qual)] = (sf.path, taken.get(ps, "<module>") if ps else "<module>")
        if sf.lang == "go":
            self._go_module(sf)

    # ------------------------------------------------------------ Go typing
    @staticmethod
    def _go_result(sf, n):
        """A method's result types without package qualifiers or names: '(*Profile,error)'."""
        r = n.child_by_field_name("result")
        if r is None:
            return ""
        if r.type == "parameter_list":           # (res []Article, next string, err error): the types, once per name
            parts = []
            for p in r.named_children:
                t = p.child_by_field_name("type")
                names = [c for c in p.named_children if c.type == "identifier"]
                parts += [sf.node_text(t) if t is not None else sf.node_text(p)] * max(1, len(names))
            text = ",".join(parts)
        else:
            text = sf.node_text(r)
        return re.sub(r"\b\w+\.", "", re.sub(r"\s+", "", text)).strip("()")

    def _go_function(self, sf, n, key, cls, name):
        d = os.path.dirname(sf.path)
        prod = not sf.path.endswith("_test.go")   # _test.go files are never linked into the binary (and `package x_test` is another package)
        if prod and cls and n.type == "method_declaration" and name:
            self._go_methods.setdefault((d, cls), {}).setdefault(name, key)
            self._go_results.setdefault(key, self._go_result(sf, n))
        if prod and n.type == "function_declaration" and name:
            res = n.child_by_field_name("result")
            if res is not None and res.type == "parameter_list":
                res = next((pd.child_by_field_name("type") for pd in res.named_children if pd.type == "parameter_declaration"), None)
            t = _go_type(sf, res) if res is not None else None
            if t:
                self._go_results.setdefault((d, name), (sf.path,) + t)
        found = []
        for plist in (n.child_by_field_name("receiver"), n.child_by_field_name("parameters")):
            for pd in (plist.named_children if plist is not None else ()):
                if pd.type in ("parameter_declaration", "variadic_parameter_declaration"):
                    t = _go_type(sf, pd.child_by_field_name("type")) if pd.type == "parameter_declaration" else None
                    for nm in pd.children_by_field_name("name"):
                        found.append((pd.start_byte, sf.node_text(nm), ("type",) + t if t else None))
        body = n.child_by_field_name("body")
        if body is not None:
            self._go_decls(sf, body, found)
        found.sort(key=lambda x: x[0])
        self._go_vars[key] = {v: spec for _b, v, spec in found}      # later declarations shadow earlier ones
        recv = n.child_by_field_name("receiver")
        for pd in (recv.named_children if recv is not None else ()):      # except the receiver: a same-named variable
            if pd.type == "parameter_declaration":                         # of unknown type lives in a nested block
                t = _go_type(sf, pd.child_by_field_name("type"))
                for nm in pd.children_by_field_name("name"):
                    if t and self._go_vars[key].get(sf.node_text(nm)) is None:
                        self._go_vars[key][sf.node_text(nm)] = ("type",) + t

    def _go_decls(self, sf, node, found):
        """Variable declarations in a Go block, not descending into nested function literals."""
        stack = [node]
        while stack:
            x = stack.pop()
            for c in x.children:
                if c.type == "func_literal":
                    continue
                if c.type == "short_var_declaration":
                    left, right = c.child_by_field_name("left"), c.child_by_field_name("right")
                    names = [v for v in (left.named_children if left is not None else ()) if v.type == "identifier"]
                    vals = right.named_children if right is not None else []
                    for i, v in enumerate(names):
                        spec = _go_value_spec(sf, vals[i]) if len(vals) == len(names) else (_go_value_spec(sf, vals[0]) if i == 0 and vals else None)
                        found.append((c.start_byte, sf.node_text(v), spec))
                elif c.type == "var_spec":
                    t = _go_type(sf, c.child_by_field_name("type"))
                    val = c.child_by_field_name("value")
                    vals = val.named_children if val is not None else []
                    for i, v in enumerate(c.children_by_field_name("name")):
                        spec = ("type",) + t if t else (_go_value_spec(sf, vals[i]) if i < len(vals) else None)
                        found.append((c.start_byte, sf.node_text(v), spec))
                stack.append(c)

    def _go_module(self, sf):
        d = os.path.dirname(sf.path)
        found = []
        for c in sf.tree.root_node.children:
            if c.type == "var_declaration":
                self._go_decls(sf, c, found)
            elif c.type == "type_declaration" and not sf.path.endswith("_test.go"):   # test types never shadow production ones
                for ts in c.named_children:
                    if ts.type != "type_spec" or ts.child_by_field_name("name") is None:
                        continue
                    tname, t = sf.node_text(ts.child_by_field_name("name")), ts.child_by_field_name("type")
                    if t is not None and t.type == "struct_type":
                        fields, embeds = {}, []
                        for fd in walk(t):
                            if fd.type != "field_declaration":
                                continue
                            ft = _go_type(sf, fd.child_by_field_name("type"))
                            names = fd.children_by_field_name("name")
                            if not names and ft:              # embedded field: named by its type
                                embeds.append(ft[1])
                                fields.setdefault(ft[1], (sf.path,) + ft)
                            for nm in names:
                                fields[sf.node_text(nm)] = (sf.path,) + ft if ft else None
                        self._go_structs[(d, tname)] = fields
                        self._go_embeds[(d, tname)] = embeds
                    elif t is not None and t.type == "interface_type":
                        self._go_iface_results[(d, tname)] = {sf.node_text(m.child_by_field_name("name")): self._go_result(sf, m) for m in t.named_children
                                                              if m.type in ("method_elem", "method_spec") and m.child_by_field_name("name") is not None}
                        self._go_ifaces[(d, tname)] = {sf.node_text(m.child_by_field_name("name")) for m in t.named_children
                                                      if m.type in ("method_elem", "method_spec") and m.child_by_field_name("name") is not None}
        found.sort(key=lambda x: x[0])
        self._go_vars.setdefault((sf.path, "<module>"), {}).update({v: spec for _b, v, spec in found})

    def _go_func_value(self, sf, v):
        """Function keys a Go expression evaluates to as a function value: a func literal, F or pkg.F."""
        if v is None:
            return []
        if v.type == "func_literal":
            span = (sf.line(v), sf.end_line(v))
            return [(sf.path, q) for s_, e_, q in self._spans.get(sf.path, ()) if (s_, e_) == span and q.startswith("<anon")][:1]
        if v.type in ("identifier", "selector_expression") and re.match(r"^\w+(\.\w+)?$", sf.node_text(v)):
            parts = sf.node_text(v).split(".")
            if len(parts) == 2 and parts[0] not in sf.go_imports:
                return []                       # x.m: a method value or a field, not a package function
            return [k for k in self._go_resolve(sf, parts, sf.line(v)) if "." not in k[1]]
        return []

    def _go_collect_funcvars(self):
        """Go function values in package variables: `var V = f` / `var V = func(..){..}` and every later
        `V = f` / `pkg.V = f` anywhere in the module; a call V() / pkg.V() runs whichever was assigned."""
        files = [sf for sf in self.idx.files.values() if sf.lang == "go" and not sf.path.endswith("_test.go")]
        pkgvars = set()
        for sf in files:
            d = os.path.dirname(sf.path)
            for c in sf.tree.root_node.children:
                if c.type != "var_declaration":
                    continue
                for vs in walk(c):
                    if vs.type != "var_spec":
                        continue
                    val = vs.child_by_field_name("value")
                    vals = val.named_children if val is not None else []
                    for i, nm in enumerate(vs.children_by_field_name("name")):
                        pkgvars.add((d, sf.node_text(nm)))
                        for k in self._go_func_value(sf, vals[i]) if i < len(vals) else ():
                            self._go_funcvars.setdefault((d, sf.node_text(nm)), set()).add(k)
        for sf in files:
            d = os.path.dirname(sf.path)
            for n in walk(sf.tree.root_node):
                if n.type != "assignment_statement":
                    continue
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is None or right is None or len(left.named_children) != len(right.named_children):
                    continue
                for l, r in zip(left.named_children, right.named_children):
                    t = sf.node_text(l).split(".")
                    if len(t) == 1 and (d, t[0]) in pkgvars and t[0] not in self._go_scope_local(sf, sf.line(n)):
                        key = (d, t[0])
                    elif len(t) == 2 and t[0] in sf.go_imports and sf.go_imports[t[0]] is not None and (sf.go_imports[t[0]], t[1]) in pkgvars:
                        key = (sf.go_imports[t[0]], t[1])
                    else:
                        continue
                    for k in self._go_func_value(sf, r):
                        self._go_funcvars.setdefault(key, set()).add(k)

    def _go_expr_type(self, sf, node):
        """(dir, T) of a Go expression: a variable, a field chain, a constructor call or a composite literal;
        GO_EXTERNAL or None when unknown."""
        if node is None:
            return None
        spec = _go_value_spec(sf, node)
        if spec is not None:
            return self._go_spec_type(sf.path, spec)
        txt = sf.node_text(node)
        if not re.fullmatch(r"\w+(?:\.\w+)*", txt):
            return None
        return self._go_chain_type(sf, txt.split("."), sf.line(node))

    def _go_chain_type(self, sf, parts, line):
        """(dir, T) of x / x.f.g / pkg.Var.f in a Go file at a line."""
        scope = self._go_scope(sf.path, line)
        root, rest = parts[0], parts[1:]
        if root in scope:
            t = self._go_spec_type(sf.path, scope[root])
        elif root in sf.go_imports and rest:
            d = sf.go_imports[root]
            if d is None:
                return GO_EXTERNAL
            t = next((self._go_spec_type(p, self._go_vars[(p, "<module>")][rest[0]]) for p in sorted(self.idx.files)
                      if os.path.dirname(p) == d and rest[0] in self._go_vars.get((p, "<module>"), {})), None)
            rest = rest[1:]
        else:
            return None
        for fld in rest:
            if t is None or t is GO_EXTERNAL:
                return t
            t = self._go_field(t[0], t[1], fld)
        return t

    def _go_assigned_types(self, tdir, typ, field):
        """Concrete types the module stores in field `field` of struct (tdir, typ): `x.field = v` and
        `T{field: v}` outside tests. None when no assignment is seen or one of them cannot be typed."""
        if self._go_field_values is None:
            self._go_field_values = {}
            for sf in self.idx.files.values():
                if sf.lang != "go" or sf.path.endswith("_test.go"):
                    continue
                for n in walk(sf.tree.root_node):
                    pairs = []
                    if n.type == "assignment_statement":
                        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                        if left is None or right is None or len(left.named_children) != len(right.named_children):
                            continue
                        for l, r in zip(left.named_children, right.named_children):
                            if l.type == "selector_expression" and l.child_by_field_name("field") is not None:
                                pairs.append((self._go_expr_type(sf, l.child_by_field_name("operand")), sf.node_text(l.child_by_field_name("field")), r))
                    elif n.type == "composite_literal":
                        t = _go_type(sf, n.child_by_field_name("type"))
                        body = n.child_by_field_name("body")
                        if t is None or body is None:
                            continue
                        owner = self._go_spec_type(sf.path, ("type",) + t)
                        for el in body.named_children:
                            if el.type == "keyed_element" and len(el.named_children) == 2:
                                k = el.named_children[0]
                                k = k.named_children[0] if k.type == "literal_element" and k.named_children else k
                                v = el.named_children[1]
                                v = v.named_children[0] if v.type == "literal_element" and v.named_children else v
                                if k.type in ("field_identifier", "identifier"):
                                    pairs.append((owner, sf.node_text(k), v))
                    for owner, fld, v in pairs:
                        if owner is None or owner is GO_EXTERNAL or fld not in self._go_structs.get(owner, {}):
                            continue
                        vt = self._go_expr_type(sf, v)
                        if sf.node_text(v) == "nil":
                            continue
                        # a value of interface type (a constructor parameter) says nothing about the implementation
                        known = vt and vt is not GO_EXTERNAL and vt not in self._go_ifaces
                        self._go_field_values.setdefault(owner + (fld,), set()).add(vt if known else None)
        vals = self._go_field_values.get((tdir, typ, field))
        if not vals or None in vals:
            return None
        return vals

    def _go_scope_local(self, sf, line):
        """Variables declared inside the functions enclosing a line (they shadow package variables)."""
        out = {}
        for s_, e_, q in self._spans.get(sf.path, ()):
            if q != "<module>" and s_ <= line <= e_:
                out.update(self._go_vars.get((sf.path, q), {}))
        return out

    def _go_dir(self, file, pkg):
        """Package directory of a type or function named in `file` with package alias pkg; None if external."""
        if pkg is None:
            return os.path.dirname(file)
        return self.idx.files[file].go_imports.get(pkg) if file in self.idx.files else None

    def _go_scope(self, file, line):
        """Variable -> declaration spec visible at a line: the module, then each enclosing function, inner last."""
        keys = tuple(n for s_, e_, n in reversed(self._spans.get(file, ())) if s_ <= line <= e_)
        hit = self._go_scope_cache.get((file, keys))
        if hit is None:
            hit = {}
            for k in keys:
                hit.update({v: spec for v, spec in self._go_vars.get((file, k), {}).items()})
            self._go_scope_cache[(file, keys)] = hit
        return hit

    def _go_spec_type(self, file, spec):
        """A declaration spec -> (dir, T), GO_EXTERNAL, or None when unknown."""
        if spec is None:
            return None
        kind, pkg, name = spec
        d = self._go_dir(file, pkg)
        if d is None:
            return GO_EXTERNAL
        if kind == "type":
            return (d, name)
        r = self._go_results.get((d, name))
        if r is None:
            return None
        rd = self._go_dir(r[0], r[1])
        return (rd, r[2]) if rd is not None else GO_EXTERNAL

    def _go_field(self, tdir, typ, field, depth=0):
        """Type of a field of Go struct (tdir, typ), through embedded structs."""
        fields = self._go_structs.get((tdir, typ))
        if fields is None:
            return None
        if field in fields:
            f = fields[field]
            return self._go_spec_type(f[0], ("type", f[1], f[2])) if f else None
        for emb in self._go_embeds.get((tdir, typ), ()) if depth < 3 else ():
            et = self._go_spec_type(fields[emb][0], ("type", fields[emb][1], fields[emb][2]))
            if et and et is not GO_EXTERNAL:
                hit = self._go_field(et[0], et[1], field, depth + 1)
                if hit:
                    return hit
        return None

    def _go_module_of(self, d):
        """Directory of the go.mod that owns package directory d ('' for the root, None when there is none)."""
        if d not in self._go_mod_cache:
            cur, hit = d, None
            while True:
                if os.path.isfile(os.path.join(self.idx.root, cur, "go.mod")):
                    hit = cur
                    break
                if not cur:
                    break
                cur = os.path.dirname(cur)
            self._go_mod_cache[d] = hit
        return self._go_mod_cache[d]

    def _go_type_method(self, tdir, typ, method, depth=0, caller_dir=None):
        """Keys of `method` on Go type (tdir, typ): its own method, a method promoted from an embedded type,
        or for an interface every type of the caller's Go module whose method set covers the interface (a
        module cannot hand an interface a type from another module of the repository it does not import)."""
        k = self._go_methods.get((tdir, typ), {}).get(method)
        if k:
            return [k]
        iface = self._go_ifaces.get((tdir, typ))
        if iface is not None:
            if method not in iface and iface:
                return []
            mod = self._go_module_of(caller_dir if caller_dir is not None else tdir)
            want = self._go_iface_results.get((tdir, typ), {})
            cands = [ms for (d2, _t), ms in self._go_methods.items() if method in ms and iface <= set(ms) and self._go_module_of(d2) == mod]
            real = [ms for ms in cands if not re.search(r"(^|/)mocks?(/|_)|_mock\.go$|(^|/)fakes?/", ms[method][0])]
            cands = real or cands                # generated test doubles implement the interface too; they do not serve requests
            exact = [ms for ms in cands if all(self._go_results.get(ms[m], want.get(m)) == want.get(m) for m in iface)]
            return sorted(ms[method] for ms in (exact or cands))   # same method names and, when any type has them, the same result types
        for emb in self._go_embeds.get((tdir, typ), ()) if depth < 3 else ():
            f = self._go_structs[(tdir, typ)][emb]
            et = self._go_spec_type(f[0], ("type", f[1], f[2]))
            if et and et is not GO_EXTERNAL:
                hits = self._go_type_method(et[0], et[1], method, depth + 1, caller_dir)
                if hits:
                    return hits
        return []

    def _go_resolve(self, sf, parts, line):
        f, root, members = sf.path, parts[0], parts[1:]
        imports = sf.go_imports
        scope = self._go_scope(f, line) if line else {}
        if root in imports and root not in scope:
            d = imports[root]
            if d is None or not members:
                return []                       # an external package
            if len(members) == 1:               # pkg.Func(): package-level functions only, never methods named Func
                return [k for k in self._by_dir.get((d, members[0]), []) if "." not in k[1]] + sorted(self._go_funcvars.get((d, members[0]), ()))
            t = next((self._go_spec_type(p, self._go_vars[(p, "<module>")][members[0]]) for p in sorted(self.idx.files)
                      if os.path.dirname(p) == d and members[0] in self._go_vars.get((p, "<module>"), {})), None)
            members = members[1:]               # pkg.Var.Method(): through the package variable's type
        elif not members:
            fv = sorted(self._go_funcvars.get((os.path.dirname(f), root), ())) if root not in self._go_scope_local(sf, line or 0) else []
            return [k for k in self._by_dir.get((os.path.dirname(f), root), []) if "." not in k[1]] + fv
        else:
            t = self._go_spec_type(f, scope[root]) if root in scope else None
        if t is None and len(members) == 1 and root not in imports:
            # nothing is known about the receiver: a same-package method of that name, only when unambiguous
            cands = [k for k in self._by_dir.get((os.path.dirname(f), members[0]), []) if "." in k[1]]
            return cands if len(cands) <= 3 else []
        if t is None or t is GO_EXTERNAL:
            return []
        tdir, typ = t
        root_t = t
        owner = None
        for fld in members[:-1]:
            owner = (tdir, typ, fld)
            t = self._go_field(tdir, typ, fld)
            if t is None or t is GO_EXTERNAL:
                return []
            tdir, typ = t
        hits = self._go_type_method(tdir, typ, members[-1], caller_dir=os.path.dirname(f))
        if len(hits) > 1 and owner is not None and (tdir, typ) in self._go_ifaces:
            # an interface-typed field: the implementations the program stores in it, when every store is typed
            conc = self._go_assigned_types(*owner)
            if conc:
                keep = {self._go_methods.get(c, {}).get(members[-1]) for c in conc}
                hits = [h for h in hits if h in keep] or hits
        if len(hits) > 1 and len(members) > 1:
            # x.field.M() where x's own type also satisfies the field's interface: the field holds another type
            own = self._go_methods.get(root_t, {}).get(members[-1])
            hits = [h for h in hits if h != own] or hits
        return hits

    def _collect_reexports(self, sf):
        if sf.lang not in JS_LANGS:
            return
        rx = {}
        for m in re.finditer(r"(?:module\.exports|exports)\.(\w+)\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)", sf.text):
            t = self.idx.resolve(sf, m.group(2))
            if t: rx[m.group(1)] = t
        for m in re.finditer(r"export\s*\{([^}]*)\}\s*from\s*['\"]([^'\"]+)['\"]", sf.text):
            t = self.idx.resolve(sf, m.group(2))
            if t:
                for nm in m.group(1).split(","):
                    nm = nm.strip().split(" as ")[-1].strip()
                    if nm: rx[nm] = t
        stars = [self.idx.resolve(sf, m.group(1)) for m in re.finditer(r"export\s*\*\s*from\s*['\"]([^'\"]+)['\"]", sf.text)]
        stars = [t for t in stars if t]
        if stars:
            rx["*"] = stars
        obj = re.search(r"module\.exports\s*=\s*\{([^}]*)\}", sf.text)
        if obj:
            for nm in obj.group(1).split(","):
                nm = nm.strip().split(":")[0].strip()
                if nm in sf.bindings:
                    t = self.idx.resolve(sf, sf.bindings[nm])
                    if t: rx.setdefault(nm, t)
        if rx:
            self.reexports[sf.path] = rx

    # ------------------------------------------------------------ JS / Python instances
    def _collect_instances(self, sf):
        """Locals that hold an instance of a class: `const c = new ItemController()` (JS/TS), `svc = ItemService()`
        (Python). Recorded per enclosing function; resolved to a class only when the class is in the repository."""
        if sf.lang in JS_LANGS:
            for m in re.finditer(r"(?:\bconst|\blet|\bvar)\s+(\w+)\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)((?:\s*\.\s*\w+)+)", sf.text):
                if sf.bindings.get(m.group(1)) == m.group(2):
                    self._binding_members.setdefault(sf.path, {})[m.group(1)] = re.findall(r"\w+", m.group(3))
        by_span = {(s_, e_): q for s_, e_, q in self._spans.get(sf.path, ())}
        ftypes = FUNC_TYPES.get(sf.lang, ())
        for n in walk(sf.tree.root_node):
            if n.type in ftypes and n.is_named:     # parameters shadow outer instances of the same name
                q = by_span.get((sf.line(n), sf.end_line(n)))
                ps = n.child_by_field_name("parameters") or n.child_by_field_name("parameter")
                if q and ps is not None:
                    names = set(re.findall(r"[A-Za-z_$][\w$]*", re.sub(r"(:[^,)=]*|=[^,)]*)", "", sf.node_text(ps))))
                    self._inst.setdefault((sf.path, q), {}).update({nm: None for nm in names})
                continue
            if sf.lang in JS_LANGS and n.type == "variable_declarator":
                name, val = n.child_by_field_name("name"), n.child_by_field_name("value")
                while val is not None and val.type in ("await_expression", "parenthesized_expression", "as_expression", "non_null_expression", "satisfies_expression"):
                    val = val.named_children[0] if val.named_children else None
                if name is None or name.type != "identifier" or val is None:
                    continue
                if val.type == "call_expression":     # a container lookup: Container.get(AuthService), container.resolve(Svc)
                    fn_, args_ = val.child_by_field_name("function"), val.child_by_field_name("arguments")
                    one = [a for a in args_.named_children] if args_ is not None else []
                    if fn_ is None or len(one) != 1 or one[0].type != "identifier" or not sf.node_text(one[0])[:1].isupper() \
                            or not re.fullmatch(r"[\w$.]*[cC]ontainer\.(get|resolve)|[\w$.]*(moduleRef|injector)\.(get|resolve)", sf.node_text(fn_)):
                        continue
                    ctor = one[0]
                elif val.type != "new_expression":
                    continue
                else:
                    ctor = val.child_by_field_name("constructor")
            elif sf.lang == "python" and n.type == "assignment":
                name, val = n.child_by_field_name("left"), n.child_by_field_name("right")
                if name is None or name.type != "identifier" or val is None or val.type != "call":
                    continue
                ctor = val.child_by_field_name("function")
                if ctor is None or not sf.node_text(ctor).split(".")[-1][:1].isupper():
                    continue
            else:
                continue
            if ctor is None or ctor.type not in ("identifier", "member_expression", "attribute"):
                continue
            scope = self.enclosing(sf.path, sf.line(n))[1]
            self._inst.setdefault((sf.path, scope), {})[sf.node_text(name)] = re.sub(r"\s+", "", sf.node_text(ctor))

    def _instance_ctor(self, file, name, line=None):
        """Constructor text of local `name` visible at `line` (innermost scope first; None: module scope only)."""
        if line is None:
            return self._inst.get((file, "<module>"), {}).get(name)
        for s_, e_, q in self._spans.get(file, ()):
            if s_ <= line <= e_ and name in self._inst.get((file, q), {}):
                return self._inst[(file, q)][name]
        return None

    def _class_of(self, sf, ctor):
        """A constructor expression -> (file, class) declared in the repository, else None."""
        parts = ctor.split(".")
        root, rest = parts[0], parts[1:]
        cands = []
        if not rest and (sf.path, root) in self.classes.classes:
            return (sf.path, root)
        if root in sf.bindings and sf.lang in JS_LANGS:
            tgt = self.idx.resolve(sf, sf.bindings[root])
            if tgt:
                tgt2, rem = self.follow(tgt, rest or [root])
                want = rem[-1] if rem else (rest[-1] if rest else root)
                cands = [(tgt2, want)]
                in_file = sorted(c for (f, c) in self.classes.classes if f == tgt2)
                if not rest and len(in_file) == 1:          # default export under another local name
                    cands.append((tgt2, in_file[0]))
        elif root in sf.bindings and sf.lang == "python":
            tfile, sym = self.idx.resolve_symbol(sf, sf.bindings[root])
            if tfile:
                cands = [(tfile, rest[-1] if rest else (sym or root))]
        elif not rest and sf.lang in JS_LANGS:
            tf = self.idx.type_file(sf, root)
            if tf:
                cands = [(tf, root)]
        return next((c for c in cands if c in self.classes.classes), None)

    def _class_method(self, file, cls, method, depth=0):
        """`method` of a repository class or the nearest repository base class that defines it. Never the
        implementations of a base: an instance of an external class (EventEmitter, Pool) calls no repo code."""
        k = (file, f"{cls}.{method}")
        if k in self.functions:
            return [k]
        if depth < 4:
            sf = self.idx.files.get(file)
            for b, _g in self.classes.classes.get((file, cls), {}).get("bases", ()):
                bc = self._class_of(sf, b) if sf is not None else None
                if bc:
                    hits = self._class_method(bc[0], bc[1], method, depth + 1)
                    if hits:
                        return hits
        return []

    def _instance_call(self, sf, file, name, members, line):
        ctor = self._instance_ctor(file, name, line)
        csf = self.idx.files.get(file)
        if not ctor and members and line is not None and csf is not None and csf.lang == "python":
            # a parameter annotated with a repository class: def handler(repo: UsersRepository = Depends(...))
            k = self.enclosing(file, line)
            span = self.functions.get(k)
            if span and k[1] != "<module>":
                src = "\n".join(csf.lines[span[0] - 1:min(span[1], line)])
                am = re.search(r"(?<![\w.])" + re.escape(name) + r"\s*:\s*(?:(?:[\w.]+\.)?(?:Optional|Annotated)\[\s*)?([A-Z]\w*)\b", src)
                if am and self._class_of(csf, am.group(1)):
                    ctor = am.group(1)
                elif am and members:
                    # a type alias: ItemRepo = Annotated[ItemRepository, Depends(...)], here or imported
                    c = self._annotated_alias(csf, am.group(1))
                    return self._class_method(c[0], c[1], members[0]) if c else None
        if not ctor or not members:
            return None
        c = self._class_of(csf, ctor) if csf is not None else None
        return self._class_method(c[0], c[1], members[0]) if c else None

    def _annotated_alias(self, sf, alias):
        """(file, class) a module-level `Alias = Annotated[Cls, ...]` names, in this file or the one it is imported from."""
        texts = [sf]
        if alias in sf.bindings:
            tf, _sym = self.idx.resolve_symbol(sf, sf.bindings[alias])
            if tf and tf in self.idx.files:
                texts.append(self.idx.files[tf])
        for tsf in texts:
            m = re.search(r"^" + re.escape(alias) + r"\s*(?::\s*\w+\s*)?=\s*(?:[\w.]+\.)?Annotated\[\s*([A-Z]\w*)\b", tsf.text, re.M)
            if m:
                return self._class_of(tsf, m.group(1))
        return None

    # ------------------------------------------------------------ lookup
    def enclosing(self, file, line):
        for s, e, name in self._spans.get(file, ()):
            if s <= line <= e:
                return (file, name)
        return (file, "<module>")

    def owner(self, file, line, keep=()):
        """The function a statement on `line` belongs to: the innermost span, lifted out of anonymous
        functions (lambdas, callbacks) into the function they are written in, unless the lambda is in `keep`
        (a registered handler) or sits at module level. Lines carry no columns, so a lambda on the same line
        as a call would otherwise capture it."""
        k = self.enclosing(file, line)
        while k[1].startswith("<anon") and k not in keep:
            p = self.parent_fn.get(k)
            if p is None or p[1] == "<module>":
                break
            k = p
        return k

    def function_at(self, file, name):
        """Function key for a (possibly bare) name in a file: exact, then `Class.name`, then `name#n`."""
        if file is None or name is None:
            return None
        if (file, name) in self.functions:
            return (file, name)
        hits = sorted(k for k in self.functions if k[0] == file and (k[1].split("#")[0] == name or k[1].split("#")[0].endswith("." + name)))
        return hits[0] if hits else None

    def function_by_span(self, file, start, end):
        """The function that is exactly (or most nearly) the span start..end: an inline handler."""
        spans = self._spans.get(file, ())
        exact = [n for s_, e_, n in spans if s_ == start and e_ == end and n != "<module>"]
        if exact:
            return (file, exact[0])
        inside = sorted(((e_ - s_, n) for s_, e_, n in spans if s_ >= start and e_ <= end and n != "<module>"), reverse=True)
        if inside:
            return (file, inside[0][1])
        return self.enclosing(file, start)

    def functions_in(self, file, cls=None):
        return sorted(k for k in self.functions if k[0] == file and not k[1].startswith("<") and (cls is None or k[1].startswith(cls + ".")))

    def follow(self, file, members):
        """Follow re-exports: (controllers/index.js, ['authController', 'register']) -> (auth.controller.js, ['register'])."""
        for _ in range(4):
            rx = self.reexports.get(file)
            if not rx or not members:
                break
            hit = rx.get(members[0])
            if isinstance(hit, str):
                file, members = hit, members[1:]
                continue
            star = next((t for t in rx.get("*", []) if self.function_at(t, members[0]) or members[0] in self.reexports.get(t, {})), None)
            if star is None:
                break
            file = star
        return file, members

    def resolve_ref(self, sf, text, line=1):
        """Resolve a handler reference ('ctrl.register', 'views.index', 'svc.homeHandler') to a function key."""
        if sf.lang == "go":
            m = re.match(r"^\s*(?:(\w+)\.)?(\w+)\s*\(.*\)\s*\.\s*(\w+)\s*$", text, re.S)
            if m and (m.group(1) is None or m.group(1) in sf.go_imports):     # pkg.NewT(x).Method: the constructor's result type
                t = self._go_spec_type(sf.path, ("call", m.group(1), m.group(2)))
                hits = self._go_type_method(t[0], t[1], m.group(3), caller_dir=os.path.dirname(sf.path)) if t and t is not GO_EXTERNAL else []
                return hits[0] if hits else None
        parts = [p for p in re.split(r"[.?!]+", re.sub(r"\s+", "", text).split("(")[0]) if re.match(r"^\w+$", p)]
        if not parts:
            return None
        hits = self._resolve(sf, self.classes.class_at(sf.path, line), parts, line, strict=True)
        if not hits and len(parts) >= 3 and sf.lang in ("javascript", "typescript", "tsx"):
            # ctrl.feed.get: a method of a nested object, or of a module the controller re-exports as a property
            tail = ".".join(parts[1:])
            cands = sorted({k for (f, dn), k in self.nested.items() if dn == tail})
            anchor = {k[0] for (f, dn), k in self.nested.items() if dn == parts[-1]} | {k[0] for k in self.functions if k[1].split("#")[0] == parts[1]}
            for f in sorted({k[0] for k in self.functions if not k[1].startswith("<")}):
                fsf = self.idx.files.get(f)
                if fsf is not None and parts[1] in getattr(fsf, "bindings", {}) and self._reachable_module(sf, parts[0], f):
                    sub = self._resolve(fsf, None, parts[1:], 1, strict=True)
                    if sub:
                        return sub[0]
            cands = [k for k in cands if self._reachable_module(sf, parts[0], k[0])] or (cands if len(cands) == 1 else [])
            return cands[0] if cands else None
        return hits[0] if hits else None

    def _reachable_module(self, sf, local, target, depth=0):
        """True when `local` in sf is bound to `target` or to an index module that re-exports it."""
        spec = getattr(sf, "bindings", {}).get(local)
        tgt = self.idx.resolve(sf, spec) if spec else None
        if not tgt:
            return False
        if tgt == target:
            return True
        tsf = self.idx.files.get(tgt)
        if tsf is None or depth > 1:
            return False
        return any(self.idx.resolve(tsf, sp) == target for sp in set(getattr(tsf, "bindings", {}).values()))

    def type_method(self, sf, type_name, method):
        """Keys of `method` on a type: the declaring class, else every implementation of the interface."""
        out = []
        tf = self.idx.type_file(sf, type_name)
        if tf:
            k = (tf, f"{type_name}.{method}")
            if k in self.functions:
                out.append(k)
        if not out:
            for (f, cls) in self.classes.impls.get(type_name, ()):
                k = (f, f"{cls}.{method}")
                if k in self.functions:
                    out.append(k)
        if not out and tf:   # inherited from a base class in the repo
            for b, _g in self.classes.classes.get((tf, type_name), {}).get("bases", ()):
                out += self.type_method(sf, b, method)
        return sorted(set(out))

    def _resolve(self, sf, cls, parts, line=None, strict=False):
        """Call-graph keys a call or reference `parts` (root and members) can reach. `strict` (handler references):
        a member reference that resolves to no function gives nothing rather than the target module."""
        f = sf.path
        root, members = parts[0], parts[1:]
        if root in ("this", "self", "cls", "base", "super"):
            if not members:
                return []
            if len(members) >= 2 and cls and members[0] in self.classes.new_fields.get((f, cls), {}):
                c = self._class_of(sf, self.classes.new_fields[(f, cls)][members[0]])     # this.svc = new Svc()
                return self._class_method(c[0], c[1], members[1]) if c else []
            if len(members) >= 2 and cls:
                ft = self.classes.field_type(f, cls, members[0])
                if ft:
                    return self.type_method(sf, ft[0], members[1])
            if cls:
                k = self.function_at(f, f"{cls}.{members[0]}")
                if k: return [k]
                if sf.lang == "python":   # self.get_queryset() inherited from a framework base is not a sibling subclass's method
                    return self._class_method(f, cls, members[0])
                for b, _g in self.classes.classes.get((f, cls), {}).get("bases", ()):
                    hits = self.type_method(sf, b, members[0])
                    if hits: return hits
            k = self.function_at(f, members[0])
            return [k] if k else []
        if sf.lang == "go":
            return self._go_resolve(sf, parts, line)
        if members and (sf.lang in JS_LANGS or sf.lang == "python") and line is not None:
            hits = self._instance_call(sf, f, root, members, line)      # const c = new ItemController(); c.list
            if hits is not None:
                return hits
        if not members:
            if cls:
                k = self.function_at(f, f"{cls}.{root}")
                if k: return [k]
            if (f, root) in self.functions:
                return [(f, root)]
        if cls and members:                      # field access without `this` (Java, C#)
            ft = self.classes.field_type(f, cls, root)
            if ft:
                return self.type_method(sf, ft[0], members[0])
        if root in sf.bindings and sf.lang in JS_LANGS:
            tgt = self.idx.resolve(sf, sf.bindings[root])
            if not tgt:
                return []
            bound = self._binding_members.get(f, {}).get(root, [])     # const ctrl = require('./controllers').users
            if bound:
                tgt2, rest = self.follow(tgt, bound + list(members))
                if not rest:
                    return [self.function_at(tgt2, "<default>") or (tgt2, "<module>")]
                k = self.function_at(tgt2, rest[0]) if len(rest) == 1 else None
                return [k] if k else ([] if strict or members else [(tgt2, "<module>")])
            if members:
                tgt2, rest = self.follow(tgt, [root] + list(members))
                if tgt2 == tgt and rest and rest[0] == root:
                    rest = list(members)
            else:
                tgt2, rest = self.follow(tgt, [root])
            if rest:
                k = self.function_at(tgt2, rest[0])
                if k: return [k]
                if len(rest) >= 2:             # Class.staticMethod / namespace.fn
                    k = self.function_at(tgt2, rest[-1])
                    if k: return [k]
            if members:
                hits = self._instance_call(sf, tgt2, root, list(members), None)   # an instance the module exports
                if hits is not None:
                    return hits
            if not members:
                return [self.function_at(tgt, "<default>") or (tgt, "<module>")]
            if strict:
                return []
            return [self.function_at(tgt2, "<default>") or (tgt2, "<module>")]
        if root in sf.bindings and sf.lang == "python":
            tfile, sym = self.idx.resolve_symbol(sf, sf.bindings[root])
            if not tfile:
                return []
            name = members[-1] if members else sym
            if sym and members:                 # imported class or object: Class.method / obj.method
                hits = self._instance_call(sf, tfile, sym, list(members), None)     # svc = ItemService() in that module
                if hits is not None:
                    return hits
                k = self.function_at(tfile, f"{sym}.{members[0]}") or self.function_at(tfile, members[0])
                return [k] if k else []
            k = self.function_at(tfile, name) if name else None
            return [k] if k else ([(tfile, "<module>")] if not members and not sym else [])
        if sf.lang in ("java", "c_sharp") or (sf.lang in JS_LANGS and root[:1].isupper()):
            if members and self.idx.type_file(sf, root):
                return self.type_method(sf, root, members[0])          # static call or constructor-less type access
            if sf.lang in ("java", "c_sharp") and not members:
                return list(self._by_dir.get((os.path.dirname(f), root), []))[:3]
        if not members:
            k = self.function_at(f, root)
            return [k] if k else []
        return []

    # ------------------------------------------------------------ edges
    def _callee_text(self, sf, n):
        fn = n.child_by_field_name("function") or n.child_by_field_name("constructor") or n.child_by_field_name("type")
        if n.type == "method_invocation":
            obj = n.child_by_field_name("object"); nm = n.child_by_field_name("name")
            return (sf.node_text(obj) + "." if obj is not None else "") + (sf.node_text(nm) if nm is not None else "")
        if fn is None and n.type == "invocation_expression" and n.children:
            return sf.node_text(n.children[0])
        return sf.node_text(fn) if fn is not None else ""

    def _edges(self, sf):
        for n in walk(sf.tree.root_node):
            if n.type not in CALL_TYPES:
                continue
            txt = re.sub(r"\s+", "", self._callee_text(sf, n))
            txt = re.sub(r"<[^<>()]*>", "", txt)            # generic arguments
            if not txt:
                continue
            # for chains like a.b().c() resolve the head a.b; the last segment of a plain a.b.c is the callee
            head = txt.split("(")[0]
            parts = [p for p in re.split(r"[.?!]+", head) if re.match(r"^\w+$", p)]
            if not parts:
                continue
            line = sf.line(n)
            caller = self.enclosing(sf.path, line)
            cls = self.classes.class_at(sf.path, line)
            for target in self._resolve(sf, cls, parts, line):
                if target and target != caller:
                    self.calls.setdefault(caller, set()).add(target)

    # ------------------------------------------------------------ queries
    def reach(self, start, depth=8):
        """Functions reachable from `start` in BFS order (deterministic: sorted neighbours)."""
        out = []; seen = {start}; q = deque([(start, 0)])
        while q:
            cur, d = q.popleft()
            out.append(cur)
            if d >= depth:
                continue
            for nx in sorted(self.calls.get(cur, ())):
                if nx not in seen:
                    seen.add(nx); q.append((nx, d + 1))
                for impl in self.implementations(nx):     # an interface or abstract method runs one of its implementations
                    if impl not in seen:
                        seen.add(impl); q.append((impl, d + 1))
        return out

    def implementations(self, key):
        """(file, 'IFace.m') -> [(impl file, 'Impl.m')] for classes in the repository that implement or extend IFace."""
        f, name = key
        if "." not in name or self.classes is None:
            return []
        cls, meth = name.split(".", 1)
        out = []
        for ifile, icls in self.classes.impls.get(cls, ()):
            k = (ifile, f"{icls}.{meth}")
            if k in self.functions and k != key:
                out.append(k)
        return out
