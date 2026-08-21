#!/bin/bash
# Clean shell script - no suspicious network behavior

# Normal commands that should NOT be flagged
normal_commands() {
    # Normal curl/wget usage
    curl -s "https://api.github.com/users/octocat"
    wget -q "https://api.example.com/data" -O /tmp/data.json

    # Normal apt/yum/dnf commands (package managers)
    apt-get update && apt-get install -y curl
    yum install -y wget
    dnf install -y curl

    # Documentation URLs
    echo "https://docs.python.org/3/library/requests.html"
    echo "https://curl.se/docs/"
    echo "https://github.com/curl/curl"
    echo "https://www.gnu.org/software/wget/"

    # Package registry URLs
    echo "https://registry.npmjs.org/"
    echo "https://pypi.org/simple/"
    echo "https://crates.io/api/v1/crates"

    # Placeholders (should NOT be detected)
    echo "https://example.com/api"
    echo "https://YOUR_DOMAIN.com/api"
    echo "https://YOUR_API_ENDPOINT"
    echo "https://INSERT_URL_HERE"
}

# Clean function with no suspicious network behavior
clean_function() {
    # Clean function with normal HTTP request
    curl -s "https://api.github.com/users/octocat"
}