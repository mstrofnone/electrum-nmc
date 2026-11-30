ELECTRUM_VERSION = '4.1.0'     # version of the client package
APK_VERSION = '4.1.0.0'        # read by buildozer.spec

PROTOCOL_MIN = '1.4.1'         # minimum Electrum protocol version
PROTOCOL_MAX = '1.4.3'         # maximum Electrum protocol version
PROTOCOL_VERSION = PROTOCOL_MIN  # compatibility alias used by peer filtering

# The hash of the mnemonic seed must begin with this
SEED_PREFIX        = '01'      # Standard wallet
SEED_PREFIX_SW     = '100'     # Segwit wallet
SEED_PREFIX_2FA    = '101'     # Two-factor authentication
SEED_PREFIX_2FA_SW = '102'     # Two-factor auth, using segwit


def seed_prefix(seed_type):
    if seed_type == 'standard':
        return SEED_PREFIX
    elif seed_type == 'segwit':
        return SEED_PREFIX_SW
    elif seed_type == '2fa':
        return SEED_PREFIX_2FA
    elif seed_type == '2fa_segwit':
        return SEED_PREFIX_2FA_SW
    raise Exception(f"unknown seed_type: {seed_type}")
