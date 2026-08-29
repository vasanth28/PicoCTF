#!/usr/bin/env python3
"""
Barebone Echo Service
Echoes back received data, converting non-printable characters to hex representation.
"""

import socket
import sys


def is_printable(byte):
    """Check if a byte is a printable ASCII character."""
    # Printable ASCII range: 32 (space) to 126 (~)
    # Also allow common whitespace: tab (9), newline (10), carriage return (13)
    return byte in (9, 10, 13) or (32 <= byte <= 126)


def format_data(data):
    """Format data by converting non-printable characters to hex representation."""
    result = []
    for byte in data:
        if is_printable(byte):
            result.append(chr(byte))
        else:
            result.append(f"\\x{byte:02x}")
    return ''.join(result)


def start_echo_service(host='127.0.0.1', port=8888):
    """Start the echo service on the specified host and port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((host, port))
        server_socket.listen(1)

        print(f"Echo service listening on {host}:{port}")
        print("Press Ctrl+C to stop")

        try:
            while True:
                client_socket, client_address = server_socket.accept()
                print(f"\nConnection from {client_address}")

                with client_socket:
                    while True:
                        data = client_socket.recv(1024)
                        if not data:
                            print(f"Connection closed by {client_address}")
                            break

                        # Format the received data
                        formatted = format_data(data)
                        print(f"Received: {formatted}")

                        # Echo back the formatted data
                        client_socket.sendall(formatted.encode('utf-8'))
                        print(f"Echoed back: {formatted}")

        except KeyboardInterrupt:
            print("\n\nShutting down echo service...")
        except Exception as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    # Default settings
    HOST = '127.0.0.1'
    PORT = 8888

    # Allow command-line arguments for host and port
    if len(sys.argv) > 1:
        HOST = sys.argv[1]
    if len(sys.argv) > 2:
        PORT = int(sys.argv[2])

    start_echo_service(HOST, PORT)
