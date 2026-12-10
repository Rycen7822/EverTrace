"""CLI entrypoint for the optional EverTrace WebUI (version path imports no HTTP runtime)."""
import argparse
import errno
from importlib.metadata import PackageNotFoundError, version
import re
import sys


DEFAULT_WEB_PORT = 18473


def _package_version():
    try:
        return version("evertrace-web")
    except PackageNotFoundError:
        return "0.0.0"


def main():
    parser = argparse.ArgumentParser(prog="evertrace-web")
    parser.add_argument("--version", action="store_true", help="print package version and exit")
    parser.add_argument("--socket", help="absolute path to the private evertraced Unix socket")
    parser.add_argument("--config-hash", help="64-hex active configuration hash")
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_WEB_PORT,
        help=f"loopback HTTP port (default {DEFAULT_WEB_PORT}; 0 for ephemeral)",
    )
    parser.add_argument("--build-id", default=None, help="optional build identifier for daemon handshake")
    args = parser.parse_args()
    if sys.version_info < (3, 12):
        parser.error("Python 3.12 or later is required for the optional Web component")
    build = _package_version()
    if args.version:
        print(f"evertrace-web {build}")
        return
    if (
        not args.socket
        or not args.socket.startswith("/")
        or not args.config_hash
        or not re.fullmatch("[0-9a-f]{64}", args.config_hash)
        or not 0 <= args.port <= 65535
    ):
        parser.error("--socket (absolute path), --config-hash (64 hex), and --port (0..65535) are required")
    build_id = args.build_id or build
    from . import BackendError
    try:
        from .server import run
        run(args.socket, args.config_hash, build_id, args.port)
    except BackendError as error:
        messages = {
            "version_mismatch": "Web and daemon package versions do not match.",
            "inactive_configuration": "Daemon mode/configuration does not match the selected context.",
            "unsafe_namespace": "The native namespace must be private and owned by this user.",
            "unsafe_socket": "The native socket must be private and owned by this user.",
        }
        print(messages.get(error.code, "Cannot read the matching daemon through its private socket."), file=sys.stderr)
        raise SystemExit(1)
    except ImportError:
        print("Optional Web dependencies are missing; assemble the matching Web component first.", file=sys.stderr)
        raise SystemExit(1)
    except OSError as error:
        message = (
            f"Requested loopback port {args.port} is already in use (pass --port PORT, or --port 0 for an ephemeral port)."
            if error.errno == errno.EADDRINUSE
            else "The local Web listener could not be opened."
        )
        print(message, file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
