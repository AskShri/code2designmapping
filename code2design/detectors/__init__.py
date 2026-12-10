"""Detectors: (RepoIndex, FactStore) -> facts. Order is fixed so fact IDs are deterministic."""
from . import config, js, graphql_js, nest, py, go, java, csharp, provided, webhooks

ALL = [config.run, js.run, graphql_js.run, nest.run, py.run, go.run, java.run, csharp.run, provided.run, webhooks.run]
