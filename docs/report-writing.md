# Writing a security report

A good report lets a busy reader understand the problem, believe it, and fix it, without asking you anything. This guide gives a structure, advice on proof of concept and severity, and a fictional example.

## Principles

- Lead with the impact in plain words, then show the evidence.
- Be precise: file, line, commit, version, and exact steps.
- Prove what you can prove, and say clearly what you did not test.
- Keep the proof of concept minimal and safe. Use your own accounts and data.
- Do not exaggerate. An honest severity builds trust and speeds up the fix.
- Keep it short enough to read in a few minutes, and put long details in clearly labeled sections.
- Stay inside the scope and rules of the program or engagement.

## Structure

1. **Title**: the weakness and the place, in one line ("Missing ownership check in invoice download allows reading other customers' invoices").
2. **Summary**: two or three sentences covering what is wrong, who can exploit it, and what the result is.
3. **Affected code or component**: repository, commit hash, file and line, and version. Link to a permanent commit URL, not to a moving branch.
4. **Description**: how the code works, where the control is missing or weak, and why that matters. Include a short excerpt.
5. **Steps to reproduce**: numbered, exact, and runnable by someone who has never seen the application. State the preconditions (accounts, settings, versions).
6. **Proof of concept**: the smallest request or script that demonstrates the issue, with the observed result.
7. **Impact**: what an attacker gains, who is affected, and what they need first. Describe realistic consequences.
8. **Severity reasoning**: likelihood and impact for this application, and the scoring (for example a CVSS vector) if the program asks for one.
9. **Recommended fix**: a concrete change, with an example if possible, and mention of related places to check.
10. **References**: documentation for the weakness class, with links you have verified.
11. **Timeline and contact** (optional): when you found it and how to reach you.

## Proof of concept: safe and minimal

- Use a local or test instance and accounts that you own. Do not read, change, or delete other people's data.
- Prefer a harmless marker (reading a record that you created for the test, a benign file, a request to your own server) over anything destructive.
- Show cause and effect: the request you send and the response that proves the issue.
- Avoid chains and extras that are not needed to prove the point.
- For races and timing issues, describe the method and the observed result, and keep the volume low.
- Never include real secrets, personal data, or working exploit kits. Redact what you must show.

## Reasoning about severity

Think in terms of the application, not the weakness name.

- **Impact**: confidentiality, integrity, availability, and the importance of the data or function involved.
- **Likelihood**: how easy it is to exploit, what access is needed first (anonymous, user, administrator), whether user interaction is needed, and how discoverable the issue is.
- **Scope**: one user, all users, or the whole infrastructure.
- **Compensating controls**: network limits, monitoring, and other layers that reduce the practical risk.

A reflected script injection on a page with no sensitive session is not the same as one on an administrator console. A missing ownership check on public data is not the same as one on invoices. State your reasoning, so the reader can adjust it with context you do not have.

## Writing style

- Use short sentences and active voice.
- Avoid marketing words and dramatic language.
- Define terms the reader may not know.
- Use code blocks for requests, responses, and code.
- Check every link, line number, and version before you send.

## Example report (fictional)

The example below is invented. The product, company, and domain do not exist.

---

**Title:** Missing ownership check in invoice download allows reading other customers' invoices

**Summary:** The endpoint `GET /api/invoices/{id}/pdf` returns any invoice to any logged-in user. It checks that the caller is authenticated but not that the invoice belongs to the caller. Invoice ids are sequential numbers, so a customer can read every invoice in the system.

**Affected code:** `billing-service` at commit `3f9c2a1`, file `src/controllers/invoice_controller.py`, function `download_invoice` (lines 41 to 58). Permalink: `https://git.example.test/acme/billing-service/blob/3f9c2a1/src/controllers/invoice_controller.py#L41-L58`

**Description:**

The handler loads the invoice by id and returns the PDF:

```python
@login_required
def download_invoice(request, invoice_id):
    invoice = Invoice.objects.get(pk=invoice_id)
    return FileResponse(open(invoice.pdf_path, "rb"))
```

`login_required` establishes who the caller is, but no condition compares `invoice.customer_id` with the caller. Other handlers in the same file filter by `customer=request.user.customer`, which shows the intended rule.

**Steps to reproduce** (test instance with two test customers, created for this report):

1. Log in as test customer A and create an invoice. Note its id (for example `1042`).
2. Log in as test customer B in a separate browser session.
3. Request `GET /api/invoices/1042/pdf` with customer B's session cookie.
4. The response is `200 OK` with customer A's invoice PDF.

**Proof of concept:**

```
GET /api/invoices/1042/pdf HTTP/1.1
Host: billing.test.example.test
Cookie: session=<customer B test session>

HTTP/1.1 200 OK
Content-Type: application/pdf
Content-Disposition: attachment; filename="invoice-1042.pdf"
```

Only invoices created for this test were accessed.

**Impact:** Any customer can read the invoices of all other customers. Invoices contain names, addresses, purchased items, and amounts. Ids are sequential, so enumeration needs only a loop over integers. No special privileges are needed beyond a normal account.

**Severity reasoning:** High. Likelihood is high (a normal account and a trivial request are enough). Impact is a large exposure of customer personal and financial data across tenants. No user interaction is needed. A suggested vector is `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`.

**Recommended fix:** Restrict the lookup to the caller's customer, and return the same response for missing and foreign invoices:

```python
invoice = get_object_or_404(Invoice, pk=invoice_id, customer=request.user.customer)
```

Review the other handlers in `invoice_controller.py` and the export endpoints for the same pattern, and add a test that requests another customer's invoice and expects `404`. Using non-sequential identifiers adds defense in depth but does not replace the check.

**References:** OWASP Top 10, A01 Broken Access Control; CWE-639.

---

## Before you send

- [ ] The title names the weakness and the place.
- [ ] A reader can reproduce it from the steps alone.
- [ ] The proof of concept used only your own data.
- [ ] Impact and severity are realistic, with reasoning.
- [ ] Links, commit hashes, and line numbers are correct.
- [ ] The fix is concrete.
- [ ] No secrets or personal data are included.
- [ ] The report follows the program's rules and format.

## See also

- [Review methodology](methodology.md)
- [Triage guide](triage-false-positives.md)
- [Tooling](tooling.md)
