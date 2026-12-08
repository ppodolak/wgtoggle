set -l cmds list status up down profile routes conflicts dns check health import hop keys killswitch traffic wifi genkey pubkey version diagnose help
complete -c wgtoggle -f
complete -c wgtoggle -n "not __fish_seen_subcommand_from $cmds" -a "$cmds"
complete -c wgtoggle -n "__fish_seen_subcommand_from up down check" -a "(wgtoggle list --names 2>/dev/null)"
complete -c wgtoggle -n "__fish_seen_subcommand_from profile" -a "(wgtoggle list --profiles 2>/dev/null)"
complete -c wgtoggle -n "__fish_seen_subcommand_from status routes" -l json
complete -c wgtoggle -n "__fish_seen_subcommand_from hop traffic killswitch" -a "(wgtoggle list --names 2>/dev/null)"
complete -c wgtoggle -n "__fish_seen_subcommand_from keys" -a "status on off"
complete -c wgtoggle -n "__fish_seen_subcommand_from wifi" -a "status set other ethernet clear"
