import { useState } from "react";

interface Props {
  onSubmit: (url: string) => void;
  loading: boolean;
  onReset: () => void;
}

export default function UrlInput({ onSubmit, loading, onReset }: Props) {
  const [url, setUrl] = useState("");

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (url.trim()) {
      onSubmit(url.trim());
    }
  };

  return (
    <form onSubmit={handleSubmit} className="flex flex-col items-center gap-4">
      <h2 className="text-2xl font-bold">Analyze a Repository</h2>
      <p className="text-gray-400">Enter a public GitHub repository URL to scan for security risks</p>
      <div className="flex w-full max-w-xl gap-2">
        <input
          type="url"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="https://github.com/owner/repo"
          className="flex-1 rounded-lg border border-gray-700 bg-gray-800 px-4 py-3 text-gray-100 placeholder-gray-500 outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500"
          disabled={loading}
        />
        <button
          type="submit"
          disabled={loading || !url.trim()}
          className="rounded-lg bg-blue-600 px-6 py-3 font-medium text-white hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {loading ? "Scanning..." : "Scan"}
        </button>
        {loading && (
          <button
            type="button"
            onClick={onReset}
            className="rounded-lg border border-gray-700 px-4 py-3 text-gray-400 hover:bg-gray-800"
          >
            Cancel
          </button>
        )}
      </div>
    </form>
  );
}
