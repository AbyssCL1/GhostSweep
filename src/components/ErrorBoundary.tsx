import { Component } from "react";
import type { ErrorInfo, ReactNode } from "react";
import { AlertTriangle, RotateCcw } from "lucide-react";

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  public override state: ErrorBoundaryState = {
    hasError: false,
    message: "",
  };

  public static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error.message || "An unexpected UI error occurred.",
    };
  }

  public override componentDidCatch(_error: Error, _info: ErrorInfo): void {
    // Error boundary captures runtime render faults cleanly without blank screens
  }

  private handleReload = () => {
    this.setState({ hasError: false, message: "" });
  };

  public override render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="flex h-dvh w-full items-center justify-center bg-canvas p-6 text-ink">
          <div className="w-full max-w-md rounded-lg border border-line bg-panel p-6 shadow-[var(--shadow-pop)]">
            <div className="flex size-11 items-center justify-center rounded-full bg-danger-soft text-danger">
              <AlertTriangle className="size-5" />
            </div>
            <h1 className="mt-4 text-base font-semibold text-ink">
              Something went wrong rendering this view
            </h1>
            <p className="mt-2 text-sm text-ink-soft leading-relaxed">
              {this.state.message}
            </p>
            <div className="mt-5 flex items-center gap-2">
              <button
                type="button"
                onClick={this.handleReload}
                className="inline-flex h-9 items-center gap-2 rounded-md bg-accent px-4 text-sm font-medium text-accent-ink transition hover:bg-accent-hover active:scale-[0.97] cursor-pointer"
              >
                <RotateCcw className="size-4" />
                Try again
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
