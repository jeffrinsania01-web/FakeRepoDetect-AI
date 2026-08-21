#!/usr/bin/env bash
"""
Development setup script for FakeRepoDetect-AI.
"""

set -e

echo "🚀 Setting up FakeRepoDetect-AI development environment..."

# Check for required tools
check_tool() {
    if ! command -v $1 &> /dev/null; then
        echo "❌ $1 is not installed. Please install it first."
        exit 1
    fi
    echo "✅ $1 found"
}

echo "Checking required tools..."
check_tool python3
check_tool node
check_tool npm
check_tool docker
check_tool docker-compose

# Backend setup
echo ""
echo "📦 Setting up backend..."
cd backend

if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

echo "Running database migrations..."
alembic upgrade head

cd ..

# Frontend setup
echo ""
echo "📦 Setting up frontend..."
cd frontend

if [ ! -d "node_modules" ]; then
    echo "Installing npm dependencies..."
    npm ci
fi

cd ..

# Create .env if it doesn't exist
if [ ! -f ".env" ]; then
    echo ""
    echo "📝 Creating .env from template..."
    cp .env.example .env
    echo "⚠️  Please edit .env and add your API keys (GITHUB_TOKEN, OPENAI_API_KEY, etc.)"
fi

# Start services with Docker Compose
echo ""
echo "🐳 Starting services with Docker Compose..."
docker-compose -f docker-compose.dev.yml up -d postgres redis

echo ""
echo "✅ Setup complete!"
echo ""
echo "To start the development servers:"
echo "  Backend:  cd backend && source venv/bin/activate && python scripts/run_backend.py"
echo "  Frontend: cd frontend && npm run dev"
echo ""
echo "Or start everything with Docker:"
echo "  docker-compose -f docker-compose.dev.yml up"