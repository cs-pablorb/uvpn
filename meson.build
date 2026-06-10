project('uvpn', 'c',
  version         : '0.1.0',
  license         : 'MPL-2.0',
  default_options : [
    'c_std=c11',
    'warning_level=2',
    'b_ndebug=if-release',
  ])

# libdco is a separate project.  For development against an uninstalled
# libdco build, point pkg-config at its build directory:
#   PKG_CONFIG_PATH=../libdco/build/meson-uninstalled meson setup build
libdco    = dependency('libdco')
libssl    = dependency('libssl',    required : true)
libcrypto = dependency('libcrypto', required : true)

uvpn_sources = [
    'src/main.c',
    'src/config.c',
    'src/reliable.c',
    'src/tls_wrap.c',
    'src/crypto.c',
    'src/session.c',
    'src/log.c',
]

uvpn_c_args = ['-DUVPN_VERSION="@0@"'.format(meson.project_version())]
if get_option('trace')
    uvpn_c_args += '-DUVPN_TRACE'
endif

# Stamp the running binary with the current git commit id.  vcs_tag()
# re-runs the command on every build and only rewrites version.h when the
# id changes, so the binary always identifies the commit it was built from.
version_h = vcs_tag(
    command  : ['git', 'describe', '--always', '--dirty', '--abbrev=12'],
    fallback : 'unknown',
    input    : 'src/version.h.in',
    output   : 'version.h',
)

executable('uvpn',
    sources              : uvpn_sources + [version_h],
    c_args               : uvpn_c_args,
    include_directories  : include_directories('.'),
    dependencies         : [libdco, libssl, libcrypto],
    install              : true)
