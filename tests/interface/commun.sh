# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 René Onier
#
# Fonctions communes aux essais d'interface (audit_ecrans.sh, parcours.sh, essai_partages.sh),
# à sourcer. Plusieurs essais peuvent tourner en même temps sur la même machine : chacun a son
# bus de session, son affichage Wayland nommé d'après son dossier de sortie, trouve son
# application par son bus et n'arrête que les processus qu'il a lancés, par leur PID, jamais
# par un motif.

# Relance SCRIPT dans la session privée du dossier de sortie SORTIE (bus de session et
# d'accessibilité, mutter sans affichage), avec SORTIE puis les autres arguments. L'appelant
# a déjà préparé l'environnement (XDG_RUNTIME_DIR=SORTIE/run, réglages, ESSAI_DANS_SESSION).
#     entrer_en_session SCRIPT SORTIE [ARGUMENT…]
entrer_en_session() {
    local script=$1; shift
    # L'activation D-Bus du bus d'accessibilité échoue sous dbus-run-session (EACCES) : il
    # est lancé à la main, avec son registre (ADR 0019 § 7). Les PID vont dans run/pids.
    exec dbus-run-session -- bash -c '
        o=$1
        aff=essai-$(basename "$o" | tr -c "[:alnum:]-" -)-$(printf %s "$o" | sha256sum | cut -c1-8)
        /usr/libexec/at-spi-bus-launcher --launch-immediately >"$o"/atspi.log 2>&1 &
        echo $! >"$o"/run/pids
        sleep 1; /usr/libexec/at-spi2-registryd >>"$o"/atspi.log 2>&1 &
        echo $! >>"$o"/run/pids
        mutter --headless --no-x11 --wayland-display="$aff" \
            --virtual-monitor 1600x1000 >"$o"/mutter.log 2>&1 &
        echo $! >>"$o"/run/pids
        for _ in $(seq 50); do [ -S "$o/run/$aff" ] && break; sleep 0.1; done
        export WAYLAND_DISPLAY=$aff; exec "$0" "$@"
    ' "$script" "$@"
}

# Le PID de l'application lancée dans cette session : celui du porteur de son nom sur le bus
# privé, où elle est seule. Vide si elle ne l'a pas pris.
pid_appli() {
    gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus \
        --method org.freedesktop.DBus.GetConnectionUnixProcessID io.github.f3nr1l.Calinda \
        2>/dev/null | sed -n 's/.*uint32 \([0-9]*\).*/\1/p'
}

# Arrête les processus de la session (accessibilité, mutter), par les PID retenus.
#     quitter_session SORTIE
quitter_session() {
    [ -f "$1"/run/pids ] || return 0
    # shellcheck disable=SC2046
    kill $(cat "$1"/run/pids) 2>/dev/null
    rm -f "$1"/run/pids
}
