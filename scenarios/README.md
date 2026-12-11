# Scenarios

Each YAML file here defines one attack scenario: the attack command,
the log source to watch, the expected rule ID, and a timeout. Run with:

    python -m orchestrator.run scenarios/<file>.yaml

Current scenarios: web_sqli_juiceshop, web_xss_juiceshop,
web_dir_bruteforce, recon_ssh_bruteforce, recon_map_scan.