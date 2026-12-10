"""One routing model for every framework.

Detectors describe routing with four fact kinds:
  router        a router object (file, local): an app, an Express Router, a Flask Blueprint, a FastAPI
                APIRouter, a gin RouterGroup, a controller class. `root` marks objects that serve
                requests without being mounted (apps, auto-discovered controllers).
  router_mount  parent router --prefix--> child router (child_local None = "the router(s) that file exports")
  global_prefix a prefix applied to every route of the service that file belongs to
  control       scope "router" (on a router object, optionally path-scoped and order-sensitive),
                scope "route" (listed on the entry point) or scope "service"
This module turns those into, for each entry point, its full path and the controls that guard it.
"""
import re
from .model import join_path, norm_path



def _pos(f):
    """Position within a line: a detector's byte offset (`pos`) or the column of its `order` [line, column]."""
    if f.get("pos") is not None:
        return f["pos"]
    o = f.get("order")
    return o[1] if isinstance(o, (list, tuple)) and len(o) > 1 else None


class Routing:
    def __init__(self, facts, service_of):
        self.service_of = service_of
        self.routers = {}
        for r in facts.by_kind("router"):
            self.routers.setdefault((r["file"], r["local"]), r)
        self.mounts = sorted(facts.by_kind("router_mount"), key=lambda m: (m["file"], m["evidence"][0]["start_line"], m["id"]))
        self.global_prefix = {}
        self.mvc_prefix = {}          # scope "mvc_controllers": an MVC convention prefix, only for routers marked mvc_controller
        self.module_prefix = {}       # module_dir set: the prefix applies only to routers in that directory
        for g in sorted(facts.by_kind("global_prefix"), key=lambda g: g["id"]):
            if g.get("module_dir") is not None and g.get("scope") != "mvc_controllers":
                self.module_prefix.setdefault(service_of(g["file"]), {}).setdefault(g["module_dir"], g["prefix"])
                continue
            (self.mvc_prefix if g.get("scope") == "mvc_controllers" else self.global_prefix).setdefault(service_of(g["file"]), g["prefix"])
        self.router_controls = {}
        self.service_controls = {}
        for c in facts.by_kind("control"):
            if c["scope"] == "router":
                self.router_controls.setdefault((c.get("router_file") or c["file"], c.get("router")), []).append(c)
            elif c["scope"] == "service":
                self.service_controls.setdefault(service_of(c["file"]), []).append(c)

    def _gp(self, path):
        """The global prefix for a route defined in `path`: the one of the innermost module directory that holds it
        (several applications in one service), else the service-wide one."""
        svc = self.service_of(path)
        mods = self.module_prefix.get(svc) or {}
        best = max((d for d in mods if path.startswith(d)), key=len, default=None)
        return mods[best] if best is not None else self.global_prefix.get(svc, "")

    def _mounts_of(self, key):
        exact = [m for m in self.mounts if m["child_file"] == key[0] and m["child_local"] == key[1] and (m["file"], m["parent"]) != key]
        if exact:
            return exact
        return [m for m in self.mounts if m["child_file"] == key[0] and m["child_local"] is None and (m["file"], m["parent"]) != key]

    def _chain(self, key, before_line, depth, seen):
        """-> (base prefix of `key`, [(router key, (line, pos) before which controls apply, base prefix)], rooted)."""
        r = self.routers.get(key)
        own = (r or {}).get("own_prefix") or ""
        if r and r["root"] and r.get("root_unless_mounted") and self._mounts_of(key):
            r = dict(r, root=False)      # a typed `app` parameter that a caller passes a (mounted) sub-app to
        if (r and r["root"]) or depth > 8 or key in seen:
            base = own if (r and r.get("no_global_prefix")) else join_path(self._gp(key[0]), own)
            if r and r.get("mvc_controller") and not r.get("no_global_prefix"):
                base = join_path(self._gp(key[0]), self.mvc_prefix.get(self.service_of(key[0]), ""), own)
            return base, [(key, before_line, base)], bool(r and r["root"])
        ms = self._mounts_of(key)
        if not ms:
            base = join_path(self._gp(key[0]), own)
            return base, [(key, before_line, base)], False
        m = ms[0]
        pbase, pctx, rooted = self._chain((m["file"], m["parent"]), (m["evidence"][0]["start_line"], _pos(m)), depth + 1, seen | {key})
        base = join_path(pbase, m["prefix"], own)
        return base, pctx + [(key, before_line, base)], rooted

    def resolve(self, ep):
        """-> (full normalized path, [control facts], rooted) for an entry_point fact."""
        key = (ep.get("router_file") or ep["file"], ep["router"])
        line = ep["evidence"][0]["start_line"]
        base, ctx, rooted = self._chain(key, (line, _pos(ep)), 0, frozenset())
        full = norm_path(join_path(base, ep["path"])) if ep["path"] != "*" else "*"
        out = []
        for rkey, (bline, bpos), rbase in ctx:
            for c in self.router_controls.get(rkey, ()):
                cline = c["evidence"][0]["start_line"]
                # registration order: by line, and on one line by the detector's `pos` (byte offset of the argument or
                # call) when both sides carry it: app.use('/p', router, auth) does not guard the router's routes
                if c.get("ordered", True) and (cline > bline or (cline == bline and bpos is not None and _pos(c) is not None and _pos(c) > bpos)):
                    continue
                if c.get("path_prefix"):
                    want = norm_path(join_path(rbase, c["path_prefix"]))
                    if not (full == want or full.startswith(want.rstrip("/") + "/")):
                        continue
                if c.get("unless_paths") and Routing._unless(c["unless_paths"], full):
                    continue                       # mw.unless({ path }): skipped for these request paths
                out.append(c)
        gp = self._gp(ep["file"])
        for c in self.service_controls.get(self.service_of(ep["file"]), ()):
            if c.get("path_prefix") and not full.startswith(norm_path(c["path_prefix"])):
                continue
            if ("routes" in c or "router_names" in c) and not self._selected(c, ep, full, gp):
                continue
            if c.get("unless_paths") and Routing._unless(c["unless_paths"], full):
                continue
            out.append(c)
        return full, out, rooted

    @staticmethod
    def _unless(entries, full):
        """koa-unless / express-unless path rules: a string matches the path exactly, a RegExp is tested on it."""
        for e in entries:
            if "exact" in e and e["exact"] is not None and norm_path(e["exact"]) == full:
                return True
            if "regex" in e:
                try:
                    if re.search(e["regex"], full, re.I if "i" in (e.get("flags") or "") else 0):
                        return True
                except re.error:
                    continue
        return False

    @staticmethod
    def _selected(c, ep, full, gp):
        """Middleware bound to a route list (Nest forRoutes): by controller class, or by method and path
        pattern relative to the global prefix; '*' segments match anything."""
        if c.get("except_routes") and Routing._selected({"routes": c["except_routes"]}, ep, full, gp):
            return False                           # an earlier rule (e.g. permitAll) already decided these paths
        if ep["router"] in (c.get("router_names") or ()):
            return True
        for method, pattern in c.get("routes") or ():
            if method not in ("ANY", ep["method"]):
                continue
            pattern = re.sub(r"\{\*{1,2}\w+[^{}]*\}", "**", pattern)   # a catch-all parameter in a rule matches any depth
            target = re.sub(r"\{[^}]*\}", "{}", full)
            for cand in sorted({norm_path(join_path(gp, pattern)), norm_path(pattern)}):
                if pattern.strip("/") in ("", "*"):
                    return True
                rx = "^" + re.escape(re.sub(r"\{[^}]*\}", "{}", cand)).replace(r"/\*\*", "(?:/.*)?").replace(r"\*", ".*").replace(r"\{\}", "[^/]+") + "$"
                if re.match(rx, target):
                    return True
        return False
