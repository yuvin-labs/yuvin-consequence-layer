"""Canonical homes for built-in Yuvin connector packages.

Imports are intentionally lazy.  Connector contracts load during runtime
bootstrap, so eagerly importing the catalog here would create a cycle between
the package catalog and the contract registry.
"""

__all__ = ["built_in_connector_descriptor", "built_in_connector_summaries"]


def __getattr__(name: str):
    if name in __all__:
        from yuvin.kernel.connector import catalog

        return getattr(catalog, name)
    raise AttributeError(name)
