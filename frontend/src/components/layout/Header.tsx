export default function Header() {
  return (
    <header className="border-b border-gray-800 bg-gray-900/50 backdrop-blur-sm">
      <div className="mx-auto flex max-w-5xl items-center justify-between px-4 py-4">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-blue-600 text-sm font-bold">
            FR
          </div>
          <div>
            <h1 className="text-lg font-semibold">FakeRepoDetect-AI</h1>
            <p className="text-xs text-gray-400">Explainable GitHub Repository Security Analysis</p>
          </div>
        </div>
        <nav className="flex gap-4 text-sm text-gray-400">
          <a href="https://github.com" className="hover:text-gray-200" target="_blank" rel="noreferrer">
            GitHub
          </a>
        </nav>
      </div>
    </header>
  );
}
