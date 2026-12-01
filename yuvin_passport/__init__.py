"""Standalone, database-free verifier surface for Consequence Passport v2."""

# Keep this package initializer dependency-free.  Importing ``__main__`` here
# would make ``python -m yuvin_passport`` execute a module already present in
# ``sys.modules`` and can produce a runtime warning on a clean verifier host.
