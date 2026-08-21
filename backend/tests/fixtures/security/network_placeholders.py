# Network Analysis Placeholders - Python
# These should NOT be detected as suspicious

# Placeholders that should NOT be detected
YOUR_API_URL = "https://YOUR_API_ENDPOINT"
YOUR_API_ENDPOINT = "https://YOUR_API_ENDPOINT"
INSERT_URL_HERE = "https://INSERT_URL_HERE"

EXAMPLE_API_URL = "https://EXAMPLE_API_URL"
EXAMPLE_URL = "https://EXAMPLE_URL"
PLACEHOLDER_URL = "https://PLACEHOLDER_URL"

TEST_API_URL = "https://TEST_API_URL"
TEST_URL = "https://TEST_URL"
FAKE_URL = "https://FAKE_URL"

CHANGE_ME_URL = "https://CHANGE_ME"
REPLACE_ME_URL = "https://REPLACE_ME_URL"
TODO_REPLACE_URL = "https://TODO_REPLACE_URL"

your_api_url = "https://your_api_url_here"
your_url = "https://your_url_here"

# These should be detected (real-looking patterns)
REAL_API_URL = "https://api.example.com/v1/users"
REAL_URL = "https://api.github.com/users/octocat"
REAL_ENDPOINT = "https://api.example.com/v1/data"

# Localhost/internal IPs that should be low severity
LOCALHOST_API = "http://localhost:8080/api"
LOCAL_API = "http://127.0.0.1:3000/api"
INTERNAL_API = "http://10.0.0.1:8080/api"
INTERNAL_API_192 = "http://192.168.1.1:8080/api"

# Documentation/example URLs that should be low
DOCS_URL = "https://docs.python.org/3/library/requests.html"
GITHUB_URL = "https://github.com/user/repo"
PYPI_URL = "https://pypi.org/project/requests/"
EXAMPLE_COM = "https://example.com/api"

# Package registry URLs
NPM_REGISTRY = "https://registry.npmjs.org/"
PYPI_REGISTRY = "https://pypi.org/simple/"
CARGO_REGISTRY = "https://crates.io/api/v1/crates"