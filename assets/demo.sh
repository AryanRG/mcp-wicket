# Sourced from the repository root by demo.tape.
cd examples/postgres-readonly || exit 1

# Keep only the decision and deciding rules from the offline CLI trace.
plan() {
    local args
    args=$(jq -nc --arg sql "$1" --argjson analyze "$2" '{sql:$sql, analyze:$analyze}') || return 1
    node ../../dist/bin.js test --tool postgres.explain_query --args "$args" |
        awk 'NR == 1 {
            color = ($1 == "ALLOW" ? 32 : ($1 == "CONFIRM" ? 33 : 31))
            printf "\033[1;%dm%s\033[0m %s\n", color, $1, $2
        }
        /deciding rules/'
}
