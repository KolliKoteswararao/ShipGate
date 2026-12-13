# shellcheck shell=bash
# Prints the IP that containers use to reach services on this machine.
# Linux Docker Engine: the docker0 bridge gateway (usually 172.17.0.1).
# Docker Desktop (Mac/Windows): the address of host.docker.internal.
fixture_host_ip() {
  if docker info --format '{{.OperatingSystem}}' 2>/dev/null | grep -qi 'docker desktop'; then
    docker run --rm --entrypoint getent shipgate-scanner-runner:latest ahostsv4 host.docker.internal \
      | awk 'NR==1 {print $1}'
  else
    docker network inspect bridge -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}'
  fi
}
