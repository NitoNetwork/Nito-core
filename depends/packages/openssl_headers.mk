package=openssl_headers
$(package)_version=3.5.10
$(package)_download_path=https://github.com/openssl/openssl/releases/download/openssl-$($(package)_version)
$(package)_file_name=openssl-$($(package)_version).tar.gz
$(package)_sha256_hash=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

# Only Qt's Linux TLS plugin needs these declarations. Generate target headers
# even when cross-compiling, without building or shipping OpenSSL libraries.
define $(package)_set_vars
  $(package)_config_opts_x86_64 = linux-x86_64
  $(package)_config_opts_aarch64 = linux-aarch64
  $(package)_config_opts_arm = linux-armv4
  $(package)_config_opts_i686 = linux-elf
  $(package)_config_opts_riscv64 = linux64-riscv64
  $(package)_config_opts_powerpc64 = linux-ppc64
  $(package)_config_opts_powerpc64le = linux-ppc64le
endef

define $(package)_config_cmds
  perl ./Configure $($(package)_config_opts) no-tests
endef

define $(package)_build_cmds
  $(MAKE) $$$$(printf '%s\n' include/openssl/*.h.in | sed 's/\.in$$$$//')
endef

define $(package)_stage_cmds
  mkdir -p $($(package)_staging_prefix_dir)/qt-openssl/include/openssl && \
  cp include/openssl/*.h $($(package)_staging_prefix_dir)/qt-openssl/include/openssl/
endef
