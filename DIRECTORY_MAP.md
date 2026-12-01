# Consequence Layer Directory Map

The active product tree is intentionally small. Removed system families are
recoverable only from the immutable pre-extraction Git archive named in the
[extraction release record](docs/YUVIN_EXTRACTION_RELEASE_RECORD.md).

```text
yuvin/
  app.py                     FastAPI application assembly
  cli.py                     canonical operator CLI
  service_container.py       single runtime service graph
  kernel/                    action lifecycle and governance authority
  connectors/
    github/                  selected GitHub package and runtime
    stripe/                  selected Stripe package and runtime
    schemas/                 connector and Passport schemas
  operator/
    routes/                  canonical API and operator routes
    static/console/          packaged console assets
yuvin_passport/              public Passport package
scripts/                     boundary, inventory, closure, and release gates
tests/                       retained product verification
docs/                        current operation and release documentation
pyproject.toml               Yuvin-only distribution metadata
```

Development-only console source lives under `yuvin/operator/ui/` and is
excluded from the Python artifact build root. Runtime package discovery is
exactly `yuvin*` and `yuvin_passport*`.
