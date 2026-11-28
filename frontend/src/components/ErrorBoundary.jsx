import { Component } from "react";

/**
 * Last-resort handler for rendering errors: shows a recovery screen instead
 * of a blank page. Error details go to the browser console only.
 */
export default class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { failed: false };
  }

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(error, info) {
    console.error("[AgentShield] Dashboard rendering error", error, info?.componentStack);
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="error-state" role="alert">
        <strong>Something went wrong in the dashboard.</strong>
        <span>Your data is not affected. Reload the page to continue.</span>
        <button type="button" onClick={() => window.location.reload()}>Reload</button>
      </div>
    );
  }
}
