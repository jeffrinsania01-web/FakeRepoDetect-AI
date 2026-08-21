# Fake credentials for testing secret detection - ALL VALUES ARE FAKE/EXAMPLE

# AWS credentials (fake)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# GitHub tokens (fake - using example patterns)
GITHUB_PAT = "ghp_abcdefghijklmnopqrstuvwxyz123456"
GITHUB_OAUTH = "gho_abcdefghijklmnopqrstuvwxyz123456"
GITHUB_APP_TOKEN = "ghs_abcdefghijklmnopqrstuvwxyz123456"
GITHUB_REFRESH = "ghr_abcdefghijklmnopqrstuvwxyz123456"

# Generic API keys (fake)
API_KEY = "STRIPE_TEST_KEY_EXAMPLE"
SECRET_KEY = "sk_test_abcdefghijklmnopqrstuvwxyz123456"
API_SECRET = "abcdefghijklmnopqrstuvwxyz1234567890"

# Passwords (fake)
PASSWORD = "SuperSecretPassword123!"
DB_PASSWORD = "MyDatabasePassword123"
ADMIN_PASS = "AdminPass123"

# Database connection strings (fake)
DATABASE_URL = "postgresql://user:fake_password@localhost:5432/mydb"
MONGO_URI = "mongodb://admin:fake_password@localhost:27017/mydb"
REDIS_URL = "redis://:fake_redis_password@localhost:6379"

# JWT Token (fake - invalid signature)
JWT_TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

# Private keys (fake - clearly marked as example)
PRIVATE_KEY_EXAMPLE = """-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0+EXAMPLE_KEY_NOT_REAL_THIS_IS_FAKE_EXAMPLE
-----END RSA PRIVATE KEY-----"""

# SSH Private Key (fake)
SSH_PRIVATE_KEY_EXAMPLE = """-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
EXAMPLE_FAKE_KEY_NOT_REAL
-----END OPENSSH PRIVATE KEY-----"""

# Slack tokens (fake)
SLACK_BOT_TOKEN = "SLACK_BOT_TOKEN_EXAMPLE"
SLACK_USER_TOKEN = "SLACK_USER_TOKEN_EXAMPLE"

# Discord token (fake)
DISCORD_TOKEN = "DISCORD_TOKEN_EXAMPLE"

# Telegram bot token (fake)
TELEGRAM_BOT_TOKEN = "123456789:ABCDefGhIJKlMnOpQrStUvWxYzAbCdEfGhIjK"

# Heroku API key (fake - using UUID format)
HEROKU_API_KEY = "123e4567-e89b-12d3-a456-426614174000"

# NPM token (fake)
NPM_TOKEN = "npm_abcdefghijklmnopqrstuvwxyz123456"

# PyPI token (fake)
PYPI_TOKEN = "pypi-AgEIcHlwaS5vcmcCZXhhbXBsZV9zY29wZQ"

# Docker Hub token (fake)
DOCKER_HUB_TOKEN = "dckr_pat_abcdefghijklmnopqrstuvwxyz123456"

# High entropy string (fake)
HIGH_ENTROPY_STRING = "abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ/+/="

# Generic assignments
api_key = "abcdefghijklmnopqrstuvwxyz123456"
secret_key = "abcdefghijklmnopqrstuvwxyz123456"
password = "MySecretPassword123"

# Placeholders that should NOT be detected
YOUR_API_KEY = "YOUR_API_KEY_HERE"
EXAMPLE_API_KEY = "EXAMPLE_API_KEY"
PLACEHOLDER_TOKEN = "INSERT_YOUR_TOKEN_HERE"
TEST_API_KEY = "TEST_API_KEY_12345"
FAKE_SECRET = "FAKE_SECRET_VALUE"
CHANGE_ME = "CHANGE_ME_PLEASE"
TODO_REPLACE = "TODO_REPLACE_WITH_REAL_KEY"

