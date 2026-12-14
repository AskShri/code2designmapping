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
        self.prefix_exclude = {}      # service -> [(method, path pattern)] that the global prefix does not apply to
        for g in sorted(facts.by_kind("global_prefix"), key=lambda g: g["id"]):
            if g.get("scope") == "mvc_controllers":
                # per project directory (module_dir) when given; `unrouted` False: only controllers with a route of their own
                self.mvc_prefix.setdefault(service_of(g["file"]), {}).setdefault(g.get("module_dir"), (g["prefix"], g.get("unrouted", True)))
                continue
            if g.get("module_dir") is not None:
                self.module_prefix.setdefault(service_of(g["file"]), {}).setdefault(g["module_dir"], g["prefix"])
                continue
            self.global_prefix.setdefault(service_of(g["file"]), g["prefix"])
            if g.get("exclude"):
                self.prefix_exclude.setdefault(service_of(g["file"]), list(g["exclude"]))   # Nest setGlobalPrefix({ exclude })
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

    def _mvc(self, path, r):
        """The MVC convention prefix for controller router `r` defined in `path`: the one registered in the innermost
        project directory that holds it (else service-wide); none for a controller without a class route when the
        convention only combines existing route models."""
        mods = self.mvc_prefix.get(self.service_of(path)) or {}
        best = max((d for d in mods if d is not None and (d == "" or path.startswith(d.rstrip("/") + "/"))), key=len, default=None)
        prefix, unrouted = mods.get(best) if best is not None else mods.get(None, ("", True))
        if not unrouted and r.get("class_route") is False:
            return ""
        return prefix

    def _mounts_of(self, key):
        exact = [m for m in self.mounts if m["child_file"] == key[0] and m["child_local"] == key[1] and (m["file"], m["parent"]) != key]
        if exact:
            return exact
        return [m for m in self.mounts if m["child_file"] == key[0] and m["child_local"] is None and (m["file"], m["parent"]) != key]

    def _mounted_root(self, key, r):
        """A root router that is served through a mount: an app mounted on another app (`app.use('/admin', admin)`,
        an exact mount of that local), or a typed `app` parameter whose callers pass it a router. Every mount is a
        copy of its routes (see _chains), so callers that disagree (the root app and a sub-app, two sub-apps) each get
        their own copy with their own prefix and controls."""
        if r.get("root_unless_mounted"):
            ms = self._mounts_of(key)
        else:
            ms = [m for m in self.mounts if m["child_file"] == key[0] and m["child_local"] == key[1] and (m["file"], m["parent"]) != key]
        return bool(ms)

    MAX_CHAINS = 16

    def _chains(self, key, before_line, depth, seen):
        """Every way `key` is served: a router mounted several times (two sub-apps passed to one register function,
        a factory result mounted twice) serves its routes once per mount.
        -> [(base prefix of `key`, [(router key, (line, pos) before which controls apply, base prefix)], rooted)]."""
        r = self.routers.get(key)
        own = (r or {}).get("own_prefix") or ""
        if r and r["root"] and self._mounted_root(key, r):
            r = dict(r, root=False)      # a sub-app mounted on another app, or a typed `app` parameter a caller passes one to
        if (r and r["root"]) or depth > 8 or key in seen:
            base = own if (r and r.get("no_global_prefix")) else join_path(self._gp(key[0]), own)
            if r and r.get("mvc_controller") and not r.get("no_global_prefix"):
                base = join_path(self._gp(key[0]), self._mvc(key[0], r), own)
            return [(base, [(key, before_line, base)], bool(r and r["root"]))]
        ms = self._mounts_of(key)
        if not ms:
            base = join_path(self._gp(key[0]), own)
            return [(base, [(key, before_line, base)], False)]
        out = []
        for m in ms:
            for pbase, pctx, rooted in self._chains((m["file"], m["parent"]), (m["evidence"][0]["start_line"], _pos(m)), depth + 1, seen | {key}):
                base = join_path(pbase, m["prefix"], own)
                out.append((base, pctx + [(key, before_line, base)], rooted))
                if len(out) >= self.MAX_CHAINS:
                    return out
        return out

    def _chain(self, key, before_line, depth, seen):
        """-> the first of _chains: (base prefix, context, rooted)."""
        return self._chains(key, before_line, depth, seen)[0]

    def resolve(self, ep):
        """-> (full normalized path, [control facts], rooted) for an entry_point fact: its first copy."""
        return self.resolve_all(ep)[0]

    def resolve_all(self, ep):
        """-> [(full normalized path, [control facts], rooted)], one per distinct path the route is served at. Two
        mounts that serve it at the same path keep the controls both apply; a control only one applies is kept
        marked conditional (the request may be answered by the other copy)."""
        key = (ep.get("router_file") or ep["file"], ep["router"])
        line = ep["evidence"][0]["start_line"]
        by_path = {}
        for base, ctx, rooted in self._chains(key, (line, _pos(ep)), 0, frozenset()):
            full, ctls, rooted = self._resolve_chain(ep, base, ctx, rooted)
            by_path.setdefault(full, []).append((ctls, rooted))
        res = []
        for full, copies in by_path.items():
            if len(copies) == 1:
                res.append((full, copies[0][0], copies[0][1]))
                continue
            ids = [{c["id"] for c in ctls} for ctls, _r in copies]
            common = set.intersection(*ids)
            merged, seen_ids = [], set()
            for ctls, _r in copies:
                for c in ctls:
                    if c["id"] in seen_ids:
                        continue
                    seen_ids.add(c["id"])
                    merged.append(c if c["id"] in common else dict(c, conditional=True))
            res.append((full, merged, any(r for _c, r in copies)))
        return res

    def _excluded(self, ep, full):
        """The route without the global prefix when setGlobalPrefix's `exclude` names it (by path pattern, and by
        method when given), else `full`."""
        svc = self.service_of(ep["file"])
        excl, gp = self.prefix_exclude.get(svc), norm_path(self.global_prefix.get(svc, ""))
        r = self.routers.get((ep.get("router_file") or ep["file"], ep["router"])) or {}
        if not excl or gp == "/" or r.get("no_global_prefix") or not (full == gp or full.startswith(gp + "/")):
            return full
        rel = norm_path(full[len(gp):])
        target = re.sub(r"\{[^}]*\}", "{}", rel)
        if ep.get("version_segment"):     # Nest matches `exclude` against the path without its URI version segment
            target = norm_path(re.sub(r"(^|/)" + re.escape(ep["version_segment"].strip("/")) + r"(?=/|$)", "", target, count=1))
        for method, pattern in excl:
            if method not in ("ANY", ep["method"]):
                continue
            pat = norm_path(re.sub(r"\(\.\*\)|\{\*\w*\}|\*\w*", "WILDCARDSEGMENT", pattern))
            rx = "^" + re.escape(re.sub(r"\{[^}]*\}", "{}", pat)).replace("WILDCARDSEGMENT", ".*").replace(r"\{\}", "[^/]+") + "$"
            if re.match(rx, target):
                return rel
        return full

    def _resolve_chain(self, ep, base, ctx, rooted):
        full = norm_path(join_path(base, ep["path"])) if ep["path"] != "*" else "*"
        if full != "*" and self.prefix_exclude:
            full = self._excluded(ep, full)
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
                if c.get("unless_paths"):
                    # mw.unless({ path }): skipped for these request paths; useOriginalUrl: false tests the path below
                    # the middleware's mount point (req.url)
                    tested = full
                    if c.get("unless_relative"):
                        mp = norm_path(join_path(rbase, c.get("path_prefix") or ""))
                        tested = norm_path(full[len(mp.rstrip("/")):]) if mp != "/" and full.startswith(mp.rstrip("/")) else full
                    hit = Routing._unless(c["unless_paths"], tested)
                    if hit is True:
                        continue
                    if hit == "maybe":
                        c = dict(c, conditional=True)   # skipped for some values of the route's parameters
                out.append(c)
        gp = self._gp(ep["file"])
        for c in self.service_controls.get(self.service_of(ep["file"]), ()):
            if c.get("path_prefix") and not full.startswith(norm_path(c["path_prefix"])):
                continue
            if ("routes" in c or "router_names" in c) and not self._selected(c, ep, full, gp):
                continue
            if c.get("unless_paths"):
                hit = Routing._unless(c["unless_paths"], full)
                if hit is True:
                    continue
                if hit == "maybe" or c.get("unless_relative"):
                    c = dict(c, conditional=True)
            out.append(c)
        return full, out, rooted

    _SAMPLES = ("1", "42", "abc", "file.pdf", "a-b_1.json", "550e8400-e29b-41d4-a716-446655440000")

    @staticmethod
    def _unless(entries, full):
        """koa-unless / express-unless path rules, which test the request URL: a string is compared with it exactly,
        a RegExp is tested on it. -> True (every request of the route is skipped), "maybe" (only some values of the
        route's parameters are: the control is conditional) or False. The route template is not a URL: a string
        holding a `:param` never equals one, and a parameter segment is tried with sample values."""
        params = re.findall(r"\{[^}]*\}", full)
        samples = [re.sub(r"\{[^}]*\}", v, full) for v in Routing._SAMPLES] if params else [full]
        tmpl_rx = "^" + re.sub(r"\\\{[^}]*?\\\}", "[^/]+", re.escape(full)) + "/?$" if params else None
        maybe = False
        for e in entries:
            if "exact" in e and e["exact"] is not None:
                x = e["exact"]
                if ":" in x or "{" in x:
                    continue                             # '/reports/:year' never equals a request URL
                if not params:
                    if norm_path(x) == full:
                        return True
                elif re.match(tmpl_rx, norm_path(x)):
                    maybe = True                         # '/users/42' on GET /users/{id}: that one value only
            if "regex" in e:
                try:
                    rx = re.compile(e["regex"], re.I if "i" in (e.get("flags") or "") else 0)
                except re.error:
                    maybe = True                         # a pattern that cannot be evaluated: keep the control, conditional
                    continue
                hits = [bool(rx.search(u)) for u in samples]
                if all(hits) and (not params or rx.search(full)):
                    return True
                if any(hits):
                    maybe = True
        return "maybe" if maybe else False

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
