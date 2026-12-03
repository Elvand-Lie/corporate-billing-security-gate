# Security Gate Live Demo Steps

This guide walks through reproducing the automated BOLA / CWE-639 security gate on a Pull Request, seeing the merge blocked with a verified patch diff, and then pushing the fix so the gate turns green.

## Prerequisites

- Repository pushed to GitHub with `main` as the default branch.
- Optional repository secrets for live LLM analysis (`LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`). If `LLM_API_KEY` is omitted, the workflow automatically falls back to `--offline-fallback`.

---

## Step 1 — Commit 1: Introduce Unguarded Invoice Route (`feat/invoice-download`)

Create the feature branch from `main` and add `GET /api/invoices/{invoice_id}` **without** checking `invoice.owner_id == current_user.id`:

```bash
git checkout main
git pull origin main
git checkout -b feat/invoice-download
```

Update `app/main.py` so it imports `HTTPException` and `INVOICES_BY_ID`, and adds the route:

```python
from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel

from app.auth import get_current_user
from app.data import INVOICES_BY_ID, Invoice, User, seed_data
```

Append the route handler to `app/main.py`:

```python
@app.get("/api/invoices/{invoice_id}", response_model=Invoice)
def download_invoice(
    invoice_id: int,
    current_user: User = Depends(get_current_user),
) -> Invoice:
    invoice = INVOICES_BY_ID.get(invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="Invoice not found")
    return invoice
```

Commit, push, and open PR #1 against `main`:

```bash
git add app/main.py
git commit -m "feat: add invoice download endpoint"
git push -u origin feat/invoice-download
gh pr create \
  --base main \
  --head feat/invoice-download \
  --title "feat: add invoice download endpoint" \
  --body "Adds GET /api/invoices/{invoice_id} for downloading customer invoices."
```

**Expected GitHub Actions result:**
- Workflow **Security Gate (BOLA / CWE-639)** fails with exit code `1` (red ❌ check on the PR).
- A PR comment is posted with header `🚫 MERGE BLOCKED — Verified Authorization Leak (BOLA / CWE-639)`, masked NIK evidence, copy-pasteable `curl` PoC, and the auto-verified unified `diff`.

---

## Step 2 — Commit 2: Apply Ownership Check & Re-Run Gate

Add the ownership check to `download_invoice` in `app/main.py`:

```python
@app.get("/api/invoices/{invoice_id}", response_model=Invoice)
def download_invoice(
    invoice_id: int,
    current_user: User = Depends(get_current_user),
) -> Invoice:
    invoice = INVOICES_BY_ID.get(invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="Invoice not found")
    if invoice.owner_id != current_user.id:
        raise HTTPException(
            status_code=403,
            detail="Forbidden: not authorized to access this invoice",
        )
    return invoice
```

Commit and push to the same branch:

```bash
git add app/main.py
git commit -m "fix: enforce invoice ownership check (CWE-639)"
git push origin feat/invoice-download
```

**Expected GitHub Actions result:**
- Workflow re-runs automatically on `pull_request (synchronize)`.
- Live verification confirms User B receives `HTTP 403` and cannot access User A's invoice.
- Job exits with code `0` (green ✅ check on the PR) and posts `✅ SECURITY GATE PASSED — 0 Confirmed Leaks`.
