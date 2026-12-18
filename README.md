# ReconAI

**In development** · Python · [Scope module](reconai/scope.py) · [Offline tests](tests/test_scope_engine.py)

ReconAI is a security assessment project built around a simple rule. A model can suggest that two records are related, but only an explicit authorization can bring a resource into scope.

This public release contains the standalone Python authorization checks and their tests. The checks evaluate supplied values locally. They make no network requests and require no model credentials. The wider agent, live assessment tools and assessment data are outside this release.

## What the checks cover

| Rule | Behavior |
| --- | --- |
| Domain | A plain domain includes the domain itself and its subdomains. A wildcard includes only subdomains. |
| Exclusions | An excluded domain or IP range takes precedence over an inclusion of the same type. |
| Addresses | IP addresses require explicit IP or CIDR entries. Hostnames are evaluated separately, without DNS resolution. |
| URL | The URL check accepts HTTP and HTTPS, checks the host and port, and rejects embedded credentials. |
| Expiration | Host and address checks raise `ScopeViolation` after the configured authorization window expires. |

## Run the offline tests

From the repository root, use Python 3.12 in a virtual environment.

```sh
python -m pip install pytest
python -m pytest -q tests/test_scope_engine.py
```

The tests use example domains and local values. They cover wildcard boundaries, lookalike domains, exclusions, expired approvals, internationalized names and URL restrictions.

## Review boundaries

The module checks a supplied policy. It cannot verify ownership, grant permission or enforce network isolation. The authorization reference is descriptive metadata. An omitted or empty port list leaves ports unrestricted.

## Design goals

- Keep the source of each observation visible when multiple records describe the same asset.
- Flag ambiguous ownership for human review.
- Separate facts from model-generated interpretations in the final report.

## Example review

The following fictional records illustrate why scope and confidence need separate fields.

| Record | Evidence | Reviewer decision |
| --- | --- | --- |
| A-01 | Inventory lists a demo service under the approved project | Include the inventory observation |
| A-02 | A second record gives the same service a different owner | Preserve both records and flag the discrepancy |
| A-03 | A generated summary suggests a related service belongs to the project | Leave it out of scope pending confirmation |

The summary should say that ownership is disputed, cite A-01 and A-02, and keep A-03 separate. A model’s confidence cannot extend an authorization boundary.
