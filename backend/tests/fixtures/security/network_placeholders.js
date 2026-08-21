// Network Analysis Placeholders - JavaScript/TypeScript
// These should NOT be detected

// Placeholders that should NOT be detected
const YOUR_API_URL = "https://YOUR_API_ENDPOINT";
const YOUR_API_ENDPOINT = "https://YOUR_API_ENDPOINT";
const INSERT_URL_HERE = "https://INSERT_URL_HERE";

const EXAMPLE_API_URL = "https://EXAMPLE_API_URL";
const EXAMPLE_URL = "https://EXAMPLE_URL";
const PLACEHOLDER_URL = "https://PLACEHOLDER_URL";

const TEST_API_URL = "https://TEST_API_URL";
const TEST_URL = "https://TEST_URL";
const FAKE_URL = "https://FAKE_URL";

const CHANGE_ME_URL = "https://CHANGE_ME";
const REPLACE_ME_URL = "https://REPLACE_ME_URL";
const TODO_REPLACE_URL = "https://TODO_REPLACE_URL";

const your_api_url = "https://your_api_url_here";
const your_url = "https://your_url_here";

// These should be detected (real-looking patterns)
const REAL_API_URL = "https://api.example.com/v1/users";
const REAL_URL = "https://api.github.com/users/octocat";
const REAL_ENDPOINT = "https://api.example.com/v1/data";

// Localhost/internal IPs that should be low severity
const LOCALHOST_API = "http://localhost:8080/api";
const LOCAL_API = "http://127.0.0.1:3000/api";
const INTERNAL_API = "http://10.0.0.1:8080/api";
const INTERNAL_API_192 = "http://192.168.1.1:8080/api";

// Documentation/example URLs that should be low
const DOCS_URL = "https://docs.python.org/3/library/requests.html";
const GITHUB_URL = "https://github.com/user/repo";
const PYPI_URL = "https://pypi.org/project/requests/";
const EXAMPLE_COM = "https://example.com/api";

// Package registry URLs
const NPM_REGISTRY = "https://registry.npmjs.org/";
const PYPI_REGISTRY = "https://pypi.org/simple/";
const CARGO_REGISTRY = "https://crates.io/api/v1/crates";