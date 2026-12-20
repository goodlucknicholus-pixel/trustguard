TRUSTGUARD — PUBLIC DEPLOYMENT PACKAGE
======================================

This package is prepared for a public Render web service. Render supplies a public
HTTPS address ending in onrender.com. A separately purchased custom domain is optional.

FILES
- index.html: TrustGuard V2 website.
- app.py: Flask backend proxy for URLhaus lookups.
- requirements.txt: Python dependencies.
- render.yaml: Render deployment configuration.

DEPLOYMENT OVERVIEW
1. Create a GitHub repository named trustguard.
2. Upload all four files from this folder to the repository root.
3. In Render, create a new Blueprint and connect that repository, or create a Python
   Web Service using the settings below.
4. Build command: pip install -r requirements.txt
5. Start command: gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 30
6. Add environment variable URLHAUS_AUTH_KEY in the Render service's Environment settings.
   Get your own key from https://auth.abuse.ch/ . Never put the key in index.html or GitHub.
7. Deploy. Render will show the public onrender.com URL when deployment succeeds.
8. Test /api/health and perform a test scan.

IMPORTANT
- Do not publish a real API key in a public repository, screenshot, or chat.
- Do not submit private password-reset links, invitations, personal URLs, or confidential links.
  URLs submitted for scanning are sent to URLhaus.
- "No matching URLhaus record" does not mean safe. URLhaus focuses on malware-distribution URLs;
  it does not comprehensively detect phishing, fraud, or every malicious site.
- Free Render web services may sleep after 15 minutes of inactivity and take about a minute
  to wake. Review current plan limits before relying on the service.
- The included in-memory rate limit and cache are basic prototype controls, not sufficient
  abuse protection for a high-traffic production security service.
- Before a public commercial launch, review URLhaus API terms/fair-use conditions and obtain
  the appropriate provider plan. Add robust rate limiting, monitoring, privacy policy,
  abuse reporting, security review, and persistent infrastructure as needed.
