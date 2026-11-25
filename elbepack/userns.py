# ELBE - Debian Based Embedded Rootfilesystem Builder
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Linutronix GmbH

import os
import pathlib
import shutil
import subprocess
import sys

from elbepack.cli import CliError

CAP_SYS_ADMIN = 21

_ENTERED_MARKER = 'ELBE_USERNS_ENTERED'

_BINFMT_MISC = pathlib.Path('/proc/sys/fs/binfmt_misc')
_BINFMT_CONF_DIR = pathlib.Path('/usr/lib/binfmt.d')

_UNSHARE_ARGS = [
    'unshare',
    '--user', '--map-root-user', '--map-users=all', '--map-groups=all',
    '--mount',
    '--',
]


def have_cap_sys_admin():
    for line in pathlib.Path('/proc/self/status').read_text().splitlines():
        if line.startswith('CapEff:'):
            return bool(int(line.split()[1], 16) & (1 << CAP_SYS_ADMIN))

    return False


def register_qemu_binfmt():
    """
    Register the qemu-user interpreters from /usr/lib/binfmt.d/qemu-*.conf.

    binfmt_misc is namespaced per user namespace, so a freshly entered
    namespace (or a container) does not see the host's registrations.
    This is best effort: without registrations, only foreign-architecture
    builds are affected, so any failure is ignored.
    """

    confs = sorted(_BINFMT_CONF_DIR.glob('qemu-*.conf'))
    if not confs:
        return

    if not (_BINFMT_MISC / 'register').exists():
        subprocess.run(
            ['mount', '-t', 'binfmt_misc', 'binfmt_misc', str(_BINFMT_MISC)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

    register = _BINFMT_MISC / 'register'
    if not register.exists():
        return

    for conf in confs:
        try:
            lines = conf.read_text().splitlines()
        except OSError:
            continue

        for line in lines:
            line = line.strip()
            if not line.startswith(':'):
                continue

            name = line.split(':')[1]
            if not name or (_BINFMT_MISC / name).exists():
                continue

            try:
                register.write_text(line + '\n')
            except OSError:
                pass


def ensure_mount_capability():
    if have_cap_sys_admin():
        register_qemu_binfmt()
        return

    if os.environ.get(_ENTERED_MARKER):
        raise CliError(message='Still missing CAP_SYS_ADMIN after entering a new user namespace.')

    if shutil.which('unshare') is None:
        raise CliError(
            message='CAP_SYS_ADMIN is required to perform mounts, but missing. '
                    'Run as root or install unshare (util-linux) to run in a user namespace.')

    os.environ[_ENTERED_MARKER] = '1'
    os.execvp('unshare', [*_UNSHARE_ARGS, *sys.orig_argv])
