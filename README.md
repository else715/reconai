# ReconAI

**In development** · Python, LangGraph, NVIDIA NIM

I’m developing a LangGraph agent for authorized security assessments. My goal is to give reviewers a consolidated record of asset observations while keeping the approved scope visible throughout the assessment.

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

## Status

I’m working on LangGraph orchestration and NVIDIA-hosted model integration. Consolidated reporting is a design goal. This repository documents the project and its review criteria. It does not include a runnable agent or assessment data.
