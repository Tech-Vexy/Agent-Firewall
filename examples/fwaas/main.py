"""FWaaS example: run the firewall as a standalone REST API.

The implementation now lives in ``agent_firewall.fwaas``; this file just wires
up a default-configured app for local development::

    uvicorn examples.fwaas.main:app --reload
"""

from agent_firewall.fwaas import create_app, create_default_firewall

# In a real production deployment, you might load rules from a DB or YAML config.
firewall = create_default_firewall(fail_closed=True)

app = create_app(firewall=firewall)
