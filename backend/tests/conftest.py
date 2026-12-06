import os
import tempfile

# Isolate test data and never call a real LLM from tests.
os.environ.setdefault("SAFEGATE_DATA_DIR", tempfile.mkdtemp(prefix="safegate-test-"))
os.environ["SAFEGATE_LLM"] = "mock"

import pytest  # noqa: E402

from safegate.policy import Policy, set_policy_for_tests  # noqa: E402


@pytest.fixture(autouse=True)
def default_policy():
    set_policy_for_tests(Policy())
    yield
    set_policy_for_tests(None)


TEST_ADMIN = "test_admin"
TEST_ADMIN_PASSWORD = "admin-test-password-1"


@pytest.fixture(scope="session")
def admin_headers():
    """Authorization header for a seeded admin account (auth.db lives in the temp data dir)."""
    from safegate import auth

    store = auth.get_store()
    if store.get_user_row(TEST_ADMIN) is None:
        auth.create_account(store, TEST_ADMIN, "admin", TEST_ADMIN_PASSWORD)
    token, _ = store.create_session(TEST_ADMIN)
    return {"Authorization": f"Bearer {token}"}
