"""GitHub connector package exports."""

__all__ = [
    "GITHUB_CLOSE_ISSUE_IMPLEMENTATION_HASH",
    "GITHUB_CREATE_ISSUE_IMPLEMENTATION_HASH",
    "GitHubCloseIssueRuntimeFactoryV1",
    "GitHubCreateIssueRuntimeFactoryV1",
    "github_close_issue_runtime_factory",
    "github_create_issue_runtime_factory",
]


def __getattr__(name: str):
    if name in {
        "GITHUB_CLOSE_ISSUE_IMPLEMENTATION_HASH",
        "GITHUB_CREATE_ISSUE_IMPLEMENTATION_HASH",
        "GitHubCloseIssueRuntimeFactoryV1",
        "GitHubCreateIssueRuntimeFactoryV1",
        "github_close_issue_runtime_factory",
        "github_create_issue_runtime_factory",
    }:
        from yuvin.connectors.github import runtime_binding

        return getattr(runtime_binding, name)
    raise AttributeError(name)
