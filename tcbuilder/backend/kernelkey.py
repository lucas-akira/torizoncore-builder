"""
Kernel FIT public key carried over from the bootloader of the image being signed

Shared by the bootloader signing commands: when the user passes no kernel key, the key the
input bootloader already verifies the kernel with is read from its U-Boot device tree and
embedded into the device tree of the signed bootloader.
"""

import base64
import logging
import os
import shlex
import subprocess
import tempfile

import libfdt
from libfdt import QUIET_NOTFOUND

from tcbuilder.backend.kernelfit import UBOOT_TOOLS_DIR
from tcbuilder.errors import TorizonCoreBuilderError

log = logging.getLogger("torizon." + __name__)

FIT_SIGNATURE_PATH = "/signature"

DTB_MAGIC = b"\xd0\x0d\xfe\xed"

# Certificate minted around a recovered key. Its subject and validity are never looked at:
# see mint_certificate_for_pubkey().
RECOVERED_KEY_SUBJECT = "/CN=key recovered from the image being signed"
RECOVERED_KEY_DAYS = "1"


def read_verification_key(dtb):
    """Read the key a device tree's /signature node holds

    :param dtb: Device tree blob
    :returns: Dictionary describing the key, or None if the device tree carries none
    """

    try:
        fdt = libfdt.Fdt(dtb)
        signature = fdt.path_offset(FIT_SIGNATURE_PATH)
    except (libfdt.FdtException, ValueError):
        return None

    node = fdt.first_subnode(signature, QUIET_NOTFOUND)
    if node < 0:
        return None

    def prop(name):
        value = fdt.getprop(node, name, QUIET_NOTFOUND)
        return value if isinstance(value, libfdt.Property) else None

    for name in ("key-name-hint", "algo", "required", "rsa,modulus", "rsa,exponent"):
        if prop(name) is None:
            log.debug(f"Key node '{fdt.get_name(node)}' has no '{name}' property.")
            return None

    return {
        "name": prop("key-name-hint").as_str(),
        "algo": prop("algo").as_str(),
        "required": prop("required").as_str(),
        "modulus": bytes(prop("rsa,modulus")),
        "exponent": bytes(prop("rsa,exponent")),
    }


def public_key_pem(modulus, exponent):
    """Assemble an RSA public key in PEM form out of its two numbers

    U-Boot stores both as big-endian 32-bit cells, most significant first, which is the same
    order a DER integer wants.

    :param modulus: Modulus as stored in the device tree
    :param exponent: Exponent as stored in the device tree
    :returns: The key, PEM encoded
    """

    def der(tag, payload):
        if len(payload) < 0x80:
            header = bytes([len(payload)])
        else:
            length = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
            header = bytes([0x80 | len(length)]) + length
        return bytes([tag]) + header + payload

    def der_integer(value):
        value = value.lstrip(b"\0") or b"\0"
        # A leading bit set would make the integer negative.
        return der(0x02, b"\0" + value if value[0] & 0x80 else value)

    rsa_encryption = bytes([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01])
    algorithm = der(0x30, der(0x06, rsa_encryption) + der(0x05, b""))
    key = der(0x03, b"\0" + der(0x30, der_integer(modulus) + der_integer(exponent)))

    encoded = base64.b64encode(der(0x30, algorithm + key)).decode()
    body = "\n".join(encoded[pos:pos + 64] for pos in range(0, len(encoded), 64))

    return f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n"


def mint_certificate_for_pubkey(pubkey_path, cert_path):
    """Wrap a public key in a certificate signed by a key thrown away immediately after

    This is not the shortcut it looks like. The tool that embeds the key reads the certificate
    only to take its SubjectPublicKeyInfo out: rsa_pem_get_pub_key() calls PEM_read_X509() and
    then X509_get_pubkey(), and never verifies the signature. A certificate is simply the
    container the tool accepts, and the issuer of this one is nobody.

    The throwaway key is generated next to the certificate, in a temporary directory removed
    on return.

    :param pubkey_path: Path to the public key to wrap
    :param cert_path: Path of the certificate to write
    """

    with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(cert_path))) as tmpdir:
        issuer_key = os.path.join(tmpdir, "throwaway.key")
        try:
            subprocess.check_output(["openssl", "genrsa", "-out", issuer_key, "2048"],
                                    stderr=subprocess.STDOUT)
            subprocess.check_output(
                ["openssl", "x509", "-new", "-key", issuer_key,
                 "-force_pubkey", pubkey_path, "-subj", RECOVERED_KEY_SUBJECT,
                 "-days", RECOVERED_KEY_DAYS, "-out", cert_path],
                stderr=subprocess.STDOUT)
        except subprocess.CalledProcessError as exc:
            raise TorizonCoreBuilderError(exc.output.strip()) from exc


def stage_recovered_key(key, keys_dir):
    """Write a key recovered from the image being signed where fdt_add_pubkey will look for it

    Used when the user passes no key of their own. Finding the key is up to the caller, since
    where the bootloader keeps its device tree depends on the boot container format; what is
    done with the key once found is the same for all of them.

    :param key: Dictionary describing the key, from `read_verification_key`
    :param keys_dir: Path to the directory to write the recovered key to
    :returns: The key dictionary, with the certificate written to keys_dir
    """

    pubkey_path = os.path.join(keys_dir, f"{key['name']}.pub.pem")
    with open(pubkey_path, "w", encoding="utf-8") as pubkey_file:
        pubkey_file.write(public_key_pem(key["modulus"], key["exponent"]))

    mint_certificate_for_pubkey(pubkey_path, os.path.join(keys_dir, f"{key['name']}.crt"))

    log.warning(f"Warning: no kernel key was passed, so the public key '{key['name']}' already "
                "in this image is being carried over to the signed bootloader.")
    log.warning("This is the key of whoever built the image, not yours: on a Toradex image it "
                "is an engineering key meant for development and testing. Pass --kernel-key to "
                "have the bootloader verify the kernel with a key of your own.")

    return key


def add_recovered_pubkey_to_dtb(uboot_dtb_path, key, keys_dir):
    """Embed a recovered public key into a U-Boot DTB

    Done with U-Boot's own fdt_add_pubkey, which calls the same code mkimage does when it is
    handed a private key, so the node is written by U-Boot rather than assembled here.

    :param uboot_dtb_path: Path to the DTB to be updated
    :param key: Dictionary describing the key, from `stage_recovered_key`
    :param keys_dir: Path to the directory holding the recovered certificate
    """

    add_pubkey_cmd = [f"{UBOOT_TOOLS_DIR}/fdt_add_pubkey", "-a", key["algo"], "-k", keys_dir,
                      "-n", key["name"], "-r", key["required"], uboot_dtb_path]

    log.info(f"Adding public key '{key['name']}' from the image to "
             f"{os.path.basename(uboot_dtb_path)}")
    log.info(shlex.join(add_pubkey_cmd))

    try:
        subprocess.check_output(add_pubkey_cmd, text=True, stderr=subprocess.STDOUT)
    except subprocess.CalledProcessError as exc:
        raise TorizonCoreBuilderError(exc.output.strip()) from exc
