import { Component, type ReactNode } from "react";

/** Without this, an error in one screen leaves an empty window while the scan goes on. */
export class Crash extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <main className="empty loading">
        <p role="alert">The window ran into an error: {this.state.error.message}</p>
        <p>A running scan is not affected. Reload to find it again.</p>
        <button className="button primary" onClick={() => location.reload()}>
          Reload
        </button>
      </main>
    );
  }
}
