consistency#13 fixture (code2design HEAD ea03874, v0.5.2). Analyze each sub-directory on its own.

One tiny app per framework, each guarding GET /items with the same "require authentication" idiom.
Current control names (one notation per detector):
  express  'requireAuth'                    bare callable
  fastapi  'Depends(require_auth)'          wrapper kept        (py.py:326, :433)
  flask    'before_request:require_auth'    prefix kept         (py.py:239)
  spring   '@PreAuthorize'                  sigil kept          (java.py:186, :205, :207)
  aspnet   '[Authorize]'                    brackets kept       (csharp.py:111, :129, :131, :151, :193)

spring/ and aspnet/ also show the annotation argument being dropped, so different policies in one
file merge into one control (identity = control, kind, file, name; synth.py:212):
  spring: isAuthenticated() / hasRole('ADMIN') / permitAll()  -> one control '@PreAuthorize' (authz) on 3 routes;
          GET /catalog (permitAll) gets authentication=credentials and no "no authentication control" weakness
  aspnet: [Authorize] / [Authorize(Roles = "Admin")]          -> one control '[Authorize]' (authn) on 2 routes

Run:  python3 <scratch>/check.py <scratch>/fixture     (library use, writes nothing)
