"""code2design: evidence-backed data flow diagrams from source code.

Pipeline: index (tree-sitter) -> detectors (validated facts) -> call graph -> synth (IR) ->
overrides -> lint -> render / export. Deterministic: every collection is sorted by stable ID and
no ID depends on a line number, a timestamp or a hash seed.
"""
__version__ = "0.5.2"
IR_VERSION = "0.3"
READABLE_IR_VERSIONS = ("0.2", "0.3")   # 0.3 only adds optional fields
