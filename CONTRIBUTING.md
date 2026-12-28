# Contributing to ScamShield Global

ScamShield helps people spot likely scams. Contributions must never put
readers or testers at risk.

## Safe data rules

- Never commit live scam links, real phone numbers, bank/UPI details, OTPs,
  passwords, or anyone's private messages or screenshots.
- Test cases must use synthetic examples (for example `example.com` domains
  and clearly fake numbers) that cannot harm or mislead anyone.
- If you received a real scam message, describe the pattern in your own words
  instead of pasting the original with personal details.

## Detection changes

- Explain the signal your rule uses, what it should catch, and likely false
  positives in the PR description.
- Detection scores are guidance, not a guarantee: do not word UI text or docs
  as if a low score proves something is safe.
- Add or update tests/sample cases for new or changed rules, using synthetic
  data only.

## Pull requests

1. One focused change per PR.
2. Describe what changed and how you verified it.
3. Update docs if user-facing behaviour, scoring, or safety wording changes.
