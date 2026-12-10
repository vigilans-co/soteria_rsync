#!/bin/bash

# 1. Install the new executable
sudo install -m 0755 ../target/release/srsync /usr/local/bin/srsync

# 2. Restart the service (running transfers get shutdown_grace to finish)
sudo systemctl restart srsync

# 3. Verify the new binary and service status
srsync --version
systemctl status srsync
srsync key scan localhost