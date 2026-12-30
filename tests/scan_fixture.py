"""Loaded as sitecustomize only by the installed CLI smoke test."""

try:
    from startupdiff import collect

    inventory = collect.Inventory

    def confined(home, root, project, platform):
        return inventory(home, project.parent / "root", project, lambda args: b"", platform)

    collect.Inventory = confined
except Exception as error:
    # Python normally ignores sitecustomize import failures.
    raise SystemExit(2) from error
