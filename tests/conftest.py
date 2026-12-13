from pathlib import Path

import pytest

from agentgate import AnomalyModel, Gateway, issue_token, load_policy

ROOT = Path(__file__).resolve().parent.parent
SECRET = b"test-secret-0123456789-abcdefghijkl"
NOW = 1_800_000_000


@pytest.fixture
def policy():
    return load_policy(ROOT / "examples" / "policy.yaml")


@pytest.fixture
def model():
    return AnomalyModel.load(ROOT / "examples" / "model.json")


@pytest.fixture
def clock():
    return [float(NOW)]


@pytest.fixture
def gw(policy, clock):
    return Gateway(policy, SECRET, None, clock=lambda: clock[0])


@pytest.fixture
def gw_ml(policy, model, clock):
    return Gateway(policy, SECRET, model, clock=lambda: clock[0])


@pytest.fixture
def token():
    def make(agent="support-bot", scopes=None, ttl=900, session=None, secret=SECRET):
        scopes = scopes or ["kb:read", "web:read", "crm:read", "email:send", "tickets:write", "fs:read", "llm:invoke"]
        return issue_token(secret, agent, scopes, ttl, session, now=NOW)

    return make
