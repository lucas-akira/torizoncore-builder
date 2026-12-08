"""
Backend handling for secboot subcommand
"""

import hashlib
import logging
import os
import re
import shutil
import shlex
import struct
import subprocess

from tcbuilder.backend import kernel
from tcbuilder.backend.common import \
    (check_if_file_exists, get_tar_compress_program_options, get_storage_dir,
     get_tezi_image_version, is_file_type_fit, is_tcb_container_64bit,
     set_output_ownership, FUSE_CMD_TXT_NAME)
from tcbuilder.backend.initramfs import UnpackedInitramfs
from tcbuilder.backend.kernelkey import \
    (add_recovered_pubkey_to_dtb, read_verification_key, stage_recovered_key, DTB_MAGIC)
from tcbuilder.backend.kernelfit import MKIMAGE_DTC_OPT, UBOOT_TOOLS_DIR, run_mkimage
from tcbuilder.backend.ubootenv import get_env_filename, find_board
from tcbuilder.backend.platform import SECBOOT_TECH_PER_MACHINE

from tcbuilder.errors import \
    (TorizonCoreBuilderError, InvalidArgumentError,
     FileContentMissing, InvalidStateError, InvalidDataError)

log = logging.getLogger("torizon." + __name__)

DEFAULT_TCB_SIGNING_FILES_TARNAME = "tcb_signing_files.tar.gz"

SECURE_BOOT_WORKDIR = "/storage/secure_boot_workdir"

UBOOT_DTB = "u-boot.dtb"
UBOOT_DTB_NOKEYS = "u-boot.dtb-nokeys"
UBOOT_BIN_NODTB = "u-boot-nodtb.bin"
UBOOT_BIN_WITHDTB = "u-boot.bin"

SIGNING_FILES_FW_DIR = "imx-boot-tools"
IMX_MKIMAGE_DIR = "/imx-mkimage"
IMX_MKIMAGE_HASH_TXT = "head.hash"
IMX_MKIMAGE_REF_TXT = f"ref_{IMX_MKIMAGE_HASH_TXT}"
AHAB_SIGN_SCRIPT = "mx8_sign.sh"

FUSE_CMD_SCRIPT = "create_fuse_cmds.sh"

KERNEL_FIT_FILENAME = kernel.OSTREE_KERNEL_FILENAME

UBOOT_CONFIG_FILE = "uboot_config"
UBOOT_DTBS_DIR = "u-boot-dtbs"

BINMAN_OUTPUT_DIR = f"{SECURE_BOOT_WORKDIR}/binman_output"
FLASH_BIN_SIGNING_DIR = "/storage/flash_bin_signing"
SIGNED_BOOTLOADER_ARTIFACTS_DIR = "/storage/signed_bootloader_artifacts"

FLASH_BIN = "flash.bin"
ATF_BIN_GLOB = "bl31*.bin"
ATF_BIN = "bl31.bin"

UBOOT_SPL_DDR_BINARY = "u-boot-spl-ddr.bin"
UBOOT_DTB_BINARY = "u-boot.dtb.out"
BOOTLOADER_CONTAINER_NAME = {
    "apalis-imx8": "imx-boot",
    "verdin-imx8mm": "imx-boot",
    "verdin-imx8mp": "imx-boot",
}

# Machines whose kernel FIT image can be signed, mapped to the family whose handling they need.
# The family is only consulted on the HAB bootloader path, which has DTBs to copy the signature
# node into; signing the kernel itself is the same work on every machine.
KERNEL_SIGNING_SUPPORTED_MACHINES = {
    "apalis-imx8": "imx8",
    "verdin-imx8mm": "imx8m",
    "verdin-imx8mp": "imx8m",
    "verdin-am62": "k3",
    "verdin-am62p": "k3",
}

AHAB_SIGNING_SUPPORTED_MACHINES = {
    "apalis-imx8": {
        "soc": "iMX8QM", "rev": "B0", "target": "flash_b0",
        "sgk_supp": "1", "csf_template": "ahabv1_template.csf",
        # Where the U-Boot DTB is found in the input bootloader container, to carry its kernel
        # key over when the user passes none (see find_uboot_dtb_in_ahab_image).
        # Core ID mkimage_imx8 gives every AP image on QM B0, A53 or A72 alike (CORE_CA53,
        # imx8qxb0.c); the cores differ only in the meta field of the image entry.
        "ap_core_id": 4,
        # soc.mak writes u-boot-hash.bin (u-boot.bin + head.hash) at 128 KiB into the AP image:
        # dd if=u-boot-hash.bin of=u-boot-atf.bin bs=1K seek=128
        "uboot_offset_in_ap": 0x20000,
    },
}

# AHAB container format v1, the one the Apalis iMX8 (i.MX8QM B0) boots from: header tag 0x87,
# version field 0, 1 KiB container alignment. Values as written by imx-mkimage
# (flash_header_v3_t and boot_img_t in src/imx8qxb0.c) and read by U-Boot
# (include/imx_container.h). The v2 (PQC) format (tag 0x82, version field 2, 16 KiB alignment)
# is not handled: the reader below refuses it, and supporting it would need its own constants.
AHAB_V1_CONTAINER_TAG = 0x87                # imx-mkimage IVT_HEADER_TAG_B0
AHAB_V1_CONTAINER_VERSION = 0               # U-Boot CONTAINER_HDR_VERSION
AHAB_V1_CONTAINER_ALIGNMENT = 0x400         # imx-mkimage CONTAINER_ALIGNMENT
# Only used to tell a v2 container apart in error messages
AHAB_V2_CONTAINER_TAG = 0x82
AHAB_V2_CONTAINER_VERSION = 2
# version, length, tag, flags, sw_version, fuse_version, num_images, sig_blk_offset, reserved
AHAB_V1_CONTAINER_HEADER = struct.Struct("<BHBIHBBHH")
# offset (relative to the container header), size, load address, entry point, flags, meta,
# hash (digest left-aligned in 64 bytes), IV
AHAB_V1_IMAGE_ENTRY = struct.Struct("<IIQQII64s32s")
AHAB_V1_IMAGE_TYPE_MASK = 0xf
AHAB_V1_IMAGE_TYPE_EXECUTABLE = 0x3         # imx-mkimage IMG_TYPE_EXEC
AHAB_V1_IMAGE_CORE_SHIFT = 4                # imx-mkimage BOOT_IMG_FLAGS_CORE_SHIFT
AHAB_V1_IMAGE_CORE_MASK = 0xf
# The hash type is read as U-Boot's loader reads it (AHAB_HASH_TYPE_MASK 0x700 in
# arch/arm/mach-imx/imx8/ahab.c). imx-mkimage writes the encrypted flag as 0x400, inside that
# field, so an encrypted image reads as an unknown hash type and is refused.
AHAB_V1_IMAGE_HASH_SHIFT = 8
AHAB_V1_IMAGE_HASH_MASK = 0x7
AHAB_V1_IMAGE_HASH_TYPES = {0: "sha256", 1: "sha384", 2: "sha512"}

FDT_HEADER_SIZE = 8                         # magic + totalsize, the part read here

HAB_SIGNING_SUPPORTED_MACHINES = {
    "verdin-imx8mm": "imx8m",
    "verdin-imx8mp": "imx8m",
}

SECURE_BOOT_FILES_DIR = "/builder/tcbuilder/secure_boot_files"
FUSE_TEMPLATES_DIR = f"{SECURE_BOOT_FILES_DIR}/fuse_templates"
COPY_SIG_NODE_SCRIPT = "copy_signature_node_to_fdts.sh"
UPDATE_FIT_CONFIGS_KEYNAME_SCRIPT = "update_fit_configs_keyname.sh"

# Path to the OSTree root binding inside the initramfs (ramdisk).
OSTREE_ROOT_BINDING_KEY_PATH = "etc/ostree/initramfs-root-binding.key"


def copy_sig_node_to_config_of_list(input_binaries_dir, board):
    """Copy signature node in u-boot.dtb to DTBs listed in CONFIG_OF_LIST

    :param input_binaries_dir: Path to directory that has the U-Boot DTB, U-Boot config file, and
                               the CONFIG_OF_LIST DTBs
    :param board: Name of the board compatible with the OS image
    """

    machine_prefix = KERNEL_SIGNING_SUPPORTED_MACHINES[board]
    copy_sig_script = f"{machine_prefix}_{COPY_SIG_NODE_SCRIPT}"
    copy_sig_script = os.path.join(SECURE_BOOT_FILES_DIR, copy_sig_script)

    copy_sig_extra_env = {
        "PREFIX": input_binaries_dir,
        "UBOOT_CONFIG_FILE": UBOOT_CONFIG_FILE
    }

    print()
    log.info(f"Copying signature node in {UBOOT_DTB} to DTBs listed in CONFIG_OF_LIST")

    try:
        subprocess.check_output(["bash", copy_sig_script, UBOOT_DTB],
                                text=True, env=(os.environ | copy_sig_extra_env),
                                stderr=subprocess.STDOUT)
    except subprocess.CalledProcessError as exc:
        raise TorizonCoreBuilderError(
            f"Error when running {copy_sig_script}") from exc


def remove_dtb_node(dtb_file, node_path):
    """Remove a node in the provided DTB file, if it exists.

    :param dtb_file: Path to DTB file
    :param node_path: Absolute path of the node to be removed
    :returns: If the node exists, return node_path.
              Otherwise, return string 'FDT_ERR_NOTFOUND'
    """

    # Check if node path exists in DTB
    output = subprocess.run(["fdtget", dtb_file, node_path, "-p"],
                            text=True, check=False, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT)

    if output.returncode == 0:
        # Node exists, remove it
        output = subprocess.run(["fdtput", "-r", dtb_file, node_path],
                                text=True, check=False, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT)
        if output.returncode == 0:
            # Node removed successfully
            return node_path
        # Error when removing node
        log.error(output.stdout)
        raise InvalidStateError(f"Error when removing {node_path} in {dtb_file}. Aborting.")

    if "FDT_ERR_NOTFOUND" in output.stdout:
        # Node does not exist in DTB
        return "FDT_ERR_NOTFOUND"

    # Other error occurred when trying to read node in DTB file
    log.error(output.stdout)
    raise InvalidDataError(f"Error when trying to read {node_path} in {dtb_file}. Aborting.")


def remove_signature_node_in_dtbs(dtbs_dir, dtb_list):
    """Remove signature node for all DTBs in dtb_list

    :param dtbs_dir: Path to directory with the DTBs
    :param dt_of_list: List of DTB filenames (without the .dtb extension)
    """

    for dtb in dtb_list:
        dtb += ".dtb"
        sig_removal_status = remove_dtb_node(check_if_file_exists(dtb, dtbs_dir), "/signature")
        if sig_removal_status == "FDT_ERR_NOTFOUND":
            log.info(f"No previous signature node found in {dtb}.")
        else:
            log.info(f"Removed previous signature node in {dtb}.")


def add_kernel_pubkey_to_dtb(uboot_dtb_path, kernel_key_dir, kernel_key_name, kernel_key_algo):
    """Add kernel public key (in certificate format) to U-Boot DTB

    :param uboot_dtb_path: U-Boot DTB path
    :param kernel_key_dir: Path to directory with the key/certificate used to sign the kernel
    :param kernel_key_name: Name of the provided kernel key
    :param kernel_key_algo: Pair of hashing and crypto algorithms used to sign the kernel
    """
    try:
        # Check if mkimage is present in the environment
        mkimage_cmd = subprocess.check_output(
            [f"{UBOOT_TOOLS_DIR}/mkimage", "--version"],
            text=True, stderr=subprocess.STDOUT)
        log.info(f"Adding public key '{kernel_key_name}' in {kernel_key_dir} to U-Boot DTB "
                 f"using {mkimage_cmd}")

        # Add public key to U-Boot DTB
        mkimage_cmd = [f"{UBOOT_TOOLS_DIR}/mkimage", "-D", MKIMAGE_DTC_OPT, "-f", "auto-conf",
                       "-d", "/dev/null", "-g", kernel_key_name, "-k", kernel_key_dir,
                       "-K", uboot_dtb_path, "-o", kernel_key_algo, "-r", "unused.itb"]

        log.info(shlex.join(mkimage_cmd))
        print()
        mkimage_output = subprocess.check_output(mkimage_cmd, text=True, stderr=subprocess.STDOUT)

        # Remove useless FIT generated by mkimage
        if os.path.isfile("unused.itb"):
            os.remove("unused.itb")

    except subprocess.CalledProcessError as exc:
        raise TorizonCoreBuilderError(exc.output.strip()) from exc

    log.debug("---------- OUTPUT FROM MKIMAGE ----------")
    log.debug(mkimage_output)
    log.debug("--------- END OF MKIMAGE OUTPUT ---------")

    pub_match = re.search(r"Public key written to '(.*)'", mkimage_output, re.IGNORECASE)
    if pub_match:
        log.info(f"Public key written to '{pub_match.group(1)}'")
    else:
        raise InvalidStateError("Could not confirm if mkimage correctly wrote the public key. "
                                "of the kernel FIT image. Aborting.")


def assemble_flash_bin_with_binman(input_binaries_dir, dt_of_list, binman_output_dir):
    """Assemble flash.bin (bootloader container) using binman

    :param input_binaries_dir: Path to directory with all binman input binaries
    :param dt_of_list: List of DTBs in CONFIG_OF_LIST
    :param binman_output_dir: Path to directory where binman will output its results
    """

    try:
        uboot_dtb_path = check_if_file_exists(UBOOT_DTB, input_binaries_dir)
        atf_bin_path = check_if_file_exists(ATF_BIN_GLOB, input_binaries_dir)
        log.info("Assembling bootloader container with binman")

        binman_extra_env = {"SOURCE_DATE_EPOCH": "0"}
        # Running binman with the same args found when running via U-Boot Makefile
        # (based on the U-Boot Yocto Scarthgap recipe execution for the verdin-imx8mp machine)
        binman_cmd = [f"{UBOOT_TOOLS_DIR}/binman/binman", "--toolpath", UBOOT_TOOLS_DIR, "build",
                      "-u", "-d", uboot_dtb_path, "-O", binman_output_dir, "-m", "--allow-missing",
                      "-I", input_binaries_dir,
                      "-I", os.path.join(input_binaries_dir, UBOOT_DTBS_DIR),
                      "-a", f"of-list={' '.join(dt_of_list)}",
                      "-a", f"atf-bl31-path={atf_bin_path}",
                      "-a", "tee-os-path=", "-a", "ti-dm-path=", "-a", "opensbi-path=",
                      "-a", f"default-dt={dt_of_list[0]}", "-a", "scp-path=",
                      "-a", "rockchip-tpl-path=", "-a", "spl-bss-pad=", "-a", "tpl-bss-pad=1",
                      "-a", "spl-dtb=y", "-a", "tpl-dtb=", "-a", "pre-load-key-path="]

        binman_print = (" ".join([f"{key}={val}" for key, val in binman_extra_env.items()]) + " " +
                        shlex.join(binman_cmd))
        print()
        log.info(binman_print)
        print()
        binman_output = subprocess.check_output(binman_cmd, text=True,
                                                env=(os.environ | binman_extra_env),
                                                stderr=subprocess.STDOUT)

        # Check if binman generated the tools directory, then change ownership if it exists
        tools_dir = os.path.join(os.getcwd(), "tools")
        if os.path.isdir(tools_dir):
            set_output_ownership(tools_dir)

        if binman_output.rstrip() != '':
            log.debug(binman_cmd)

    except subprocess.CalledProcessError as exc:
        raise TorizonCoreBuilderError(exc.output.strip()) from exc

    if os.path.isfile(os.path.join(binman_output_dir, FLASH_BIN)):
        log.info(f"{FLASH_BIN} created successfully.")
        print()
    else:
        raise InvalidStateError(f"Binman did not generate {FLASH_BIN}.\n"
                                "Run again with debug logs enabled.")


def assemble_flash_bin_with_imx_mkimage(soc_makefile_dir, board):
    """Assemble flash.bin (bootloader container) using imx-mkimage.

    :param soc_makefile_dir: Path to imx-mkimage SoC work directory with the makefile
    :param board: Name of the board compatible with the OS image
    """

    log.info("Assembling bootloader container with imx-mkimage")
    args = AHAB_SIGNING_SUPPORTED_MACHINES[board]

    make_cmd = ["make", f"SOC_DIR={args["soc"]}", "-C", soc_makefile_dir, "-f", "soc.mak",
                f"SOC={args["soc"]}", f"REV={args["rev"]}", "dtbs=", args["target"]]

    log.info(shlex.join(make_cmd))
    try:
        make_output = subprocess.check_output(make_cmd, text=True, stderr=subprocess.STDOUT)
    except subprocess.CalledProcessError as exc:
        raise TorizonCoreBuilderError(exc.output.strip()) from exc

    log.info(make_output)

    if os.path.isfile(os.path.join(soc_makefile_dir, FLASH_BIN)):
        log.info(f"{FLASH_BIN} created successfully.")
        print()
    else:
        raise InvalidStateError(f"imx-mkimage did not generate {FLASH_BIN}.\n"
                                "Run again with debug logs enabled.")

    mkimage_log = os.path.join(soc_makefile_dir, f"mkimage-{args["target"]}.log")
    with open(mkimage_log, "w", encoding="utf-8") as log_fp:
        log_fp.write(make_output)

    mkimage_hash_txt = os.path.join(soc_makefile_dir, IMX_MKIMAGE_HASH_TXT)
    mkimage_hash_ref = os.path.join(soc_makefile_dir, IMX_MKIMAGE_REF_TXT)
    # Compare generated head.hash with the one included in the signing files tarball (ref_head.hash)
    if os.path.isfile(mkimage_hash_ref):
        with (open(mkimage_hash_txt, "r", encoding="utf-8") as txt_fp,
              open(mkimage_hash_ref, "r", encoding="utf-8") as ref_fp):
            txt = txt_fp.read().strip("\n")
            ref = ref_fp.read().strip("\n")
        log.info(f"New bootloader container was just assembled with imx-mkimage commit {txt}.")
        log.info(f"Image bootloader container was first assembled with imx-mkimage commit {ref}.")
        if ref != txt:
            log.warning(f"The imx-mkimage version included in TorizonCore Builder ({txt})"
                f"does not match the one used to first assembly the booloader ({ref}). "
                "The resulting bootloader container layout may differ between versions.")


# Based on function with the same name in imx-hab.bbclass in meta-toradex-security:
# https://github.com/toradex/meta-toradex-security/blob/83493978ad6e5b4ffde529e929afec7f31a83364/classes/imx-hab.bbclass
# pylint: disable-next=too-many-positional-arguments
def make_srk_cert_name(crypto, key_size, key_exp, dig_algo, srk_index, srk_no_ca):
    """Generate certificate name related to a Super Root Key

    :param crypto: Type of cryptographic key being used
    :param key_size: Key length for RSA; String from the generated certificate name for ECDSA
    :param key_exp: Key exponent for RSA
    :param dig_algo: Digest algorithm used in CST
    :param srk_index: Index of SRK to be used for signing
    :param src_no_ca: Whether 'fast authentication' was enabled in CST when generating the PKI tree
    """

    res = ""
    srk_index = int(srk_index)
    castr = "ca" if srk_no_ca is False else "usr"

    if srk_index < 1 or srk_index > 4:
        raise InvalidArgumentError("The SRK index must be in the range [1,4]. Aborting.")
    if crypto == "rsa":
        res = f"SRK{srk_index}_{dig_algo}_{key_size}_{key_exp}_v3_{castr}_crt.pem"
    elif crypto == "ecdsa":
        if key_size.isdigit():
            log.warning("--cst-key-size is likely not set up correctly; "
                        "check --help to understand how to set this argument for ECDSA.")
        res = f"SRK{srk_index}_{dig_algo}_{key_size}_v3_{castr}_crt.pem"
    else:
        raise InvalidArgumentError('--cst-crypto is not properly set. Aborting.')

    return res


# Based on function with the same name in imx-hab.bbclass in meta-toradex-security:
# https://github.com/toradex/meta-toradex-security/blob/83493978ad6e5b4ffde529e929afec7f31a83364/classes/imx-hab.bbclass
# pylint: disable-next=too-many-positional-arguments
def make_sub_cert_name(prefix, crypto, key_size, key_exp, dig_algo, srk_index, srk_no_ca):
    """Generate certificate name related to a subordinate key

    :param prefix: Name of the SRK subordinate key ('CSF' or 'IMG')
    :param crypto: Type of cryptographic key being used
    :param key_size: Key length for RSA; String from the generated certificate name for ECDSA
    :param key_exp: Key exponent for RSA
    :param dig_algo: Digest algorithm used in CST
    :param srk_index: Index of SRK to be used for signing
    :param src_no_ca: Whether 'fast authentication' was enabled in CST when generating the PKI tree
    """

    res = ""
    srk_index = int(srk_index)
    if srk_index < 1 or srk_index > 4:
        raise InvalidArgumentError("The SRK index must be in the range [1,4]. Aborting")
    if srk_no_ca:
        pass
    elif crypto == "rsa":
        res = f"{prefix}{srk_index}_1_{dig_algo}_{key_size}_{key_exp}_v3_usr_crt.pem"
    elif crypto == "ecdsa":
        if key_size.isdigit():
            log.warning("--cst-key-size is likely not set up correctly; "
                        "check --help to understand how to set this argument for ECDSA.")
        res = f"{prefix}{srk_index}_1_{dig_algo}_{key_size}_v3_usr_crt.pem"
    else:
        raise InvalidArgumentError('--cst-crypto is not properly set. Aborting.')

    return res


def get_cst_bin(cst_dir):
    """
    Get path of the CST binary to be used. The binary inside the CST directory will be tested first.
    If it can be executed without issues, the function will return its path. If the binary cannot be
    found in the CST directory, or if there are any errors when checking for its version, return the
    path of the CST binary installed in the TCB container as a fallback option.

    :param cst_dir: Path to CST directory tree
    :returns: String with the path to the chosen CST binary
    """

    if is_tcb_container_64bit():
        bin_rel_path = "linux64/bin/cst"
    else:
        bin_rel_path = "linux32/bin/cst"

    cst_path = os.path.join(cst_dir, bin_rel_path)
    cst_rel_path = cst_path.replace("/workdir", ".")

    if not os.path.isfile(cst_path):
        log.warning(f"CST binary not found in {cst_rel_path}. Using the built-in CST binary.")
        cst_version = subprocess.run(
            ["/usr/bin/cst", "--version"],
            text=True, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        log.info(cst_version.stdout)
        return "/usr/bin/cst"

    # Check if TCB can run the CST binary in the provided CST directory
    cst_version = subprocess.run(
        [cst_path, "--version"],
        text=True, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    if cst_version.returncode != 0:
        log.warning(cst_version.stdout)
        log.warning(f"Error when testing {cst_rel_path}. Using the built-in CST binary.")
        cst_version = subprocess.run(
            ["/usr/bin/cst", "--version"],
            text=True, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        log.info(cst_version.stdout)
        return "/usr/bin/cst"

    log.info(f"Running CST found in {cst_rel_path}.")
    log.info(cst_version.stdout)
    return cst_path


# pylint: disable-next=too-many-positional-arguments
def run_hab_signing_script(signing_dir, uboot_config_path, binman_output_dir,
                           board, cst_dir, cst_args):
    """Run the signing script for HAB-compatible modules

    :param signing_dir: Path where the signing script will be executed
    :param uboot_config_path: Path to U-Boot config file (.config)
    :param binman_output_dir: Path to directory with the binman output files
    :param board: Name of the board compatible with the OS image
    :param cst_dir: Path to CST directory tree
    :param cst_args: Dictionary with CST parameters
    """

    if os.path.isdir(signing_dir):
        shutil.rmtree(signing_dir)

    # Create signing directory with the necessary secure boot files/scripts
    shutil.copytree(SECURE_BOOT_FILES_DIR, signing_dir)
    shutil.copy(uboot_config_path, signing_dir)
    # Copy required binman output files to the signing directory
    shutil.copy(check_if_file_exists(FLASH_BIN, binman_output_dir), signing_dir)
    shutil.copy(check_if_file_exists(UBOOT_SPL_DDR_BINARY, binman_output_dir), signing_dir)
    shutil.copy(check_if_file_exists(UBOOT_DTB_BINARY, binman_output_dir), signing_dir)

    # Change to the signing directory as the script generates some files
    # in the current working directory
    os.chdir(signing_dir)
    try:
        sign_extra_env = {
            "LIBFAKETIME_PATH": "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1",
            "UBOOT_CONFIG_FILE": UBOOT_CONFIG_FILE,
            "TDX_IMX_HAB_CST_BIN": get_cst_bin(cst_dir),
            "TDX_IMX_HAB_CST_SRK": cst_args["srk_table"],
            "TDX_IMX_HAB_CST_SRK_CERT": cst_args["srk_crt"],
            "TDX_IMX_HAB_CST_CSF_CERT": cst_args["csf_crt"],
            "TDX_IMX_HAB_CST_IMG_CERT": cst_args["img_crt"]
        }
        sign_cmd = ["bash", f"{HAB_SIGNING_SUPPORTED_MACHINES[board]}_sign.sh"]

        log.info("Signing bootloader container with CST")

        sign_print = (" ".join([f"{key}={val}" for key, val in sign_extra_env.items()]) + " " +
                      shlex.join(sign_cmd))
        print()
        log.info(sign_print)
        print()
        sign_output = subprocess.check_output(sign_cmd, text=True,
                                              env=(os.environ | sign_extra_env),
                                              stderr=subprocess.STDOUT)
        log.info(sign_output)

    except subprocess.CalledProcessError as exc:
        raise TorizonCoreBuilderError(exc.output.strip()) from exc

    log.info("Bootloader container signed successfully.")

    script_env = {"TDX_IMX_HAB_CST_SRK_FUSE": cst_args["srk_fuse"]}
    subprocess.check_output(["bash", FUSE_CMD_SCRIPT,
                             HAB_SIGNING_SUPPORTED_MACHINES[board].upper(),
                             FUSE_CMD_TXT_NAME, FUSE_TEMPLATES_DIR],
                            text=True, env=(os.environ | script_env), stderr=subprocess.STDOUT)
    # Change working directory back to the default one before leaving the function
    os.chdir("/workdir")


def run_ahab_signing_script(soc_workdir, board, cst_dir, cst_args):
    """Run the signing script for AHAB-compatible modules.

    :param soc_workdir: Path to imx-mkimage SoC work directory
    :param board: Name of the board compatible with the OS image
    :param cst_dir: Path to CST directory tree
    :param cst_args: Dictionary with CST parameters
    """

    shutil.copytree(SECURE_BOOT_FILES_DIR, soc_workdir, dirs_exist_ok=True)
    board_args = AHAB_SIGNING_SUPPORTED_MACHINES[board]
    sign_script = check_if_file_exists(AHAB_SIGN_SCRIPT, SECURE_BOOT_FILES_DIR)

    try:
        sign_extra_env = {
            "TDX_IMX_HAB_CST_BIN": get_cst_bin(os.path.abspath(cst_dir)),
            "TDX_IMX_HAB_CST_SRK": cst_args["srk_table"],
            "TDX_IMX_HAB_CST_SRK_CERT": cst_args["srk_crt"],
            "TDX_IMX_HAB_CST_SGK_CERT": cst_args["sgk_crt"],
            "TDX_IMX_HAB_CST_SGK_SUPP": board_args["sgk_supp"],
            "TDX_IMX_HAB_CST_TEMPLATE": board_args["csf_template"],
            "UNSIGNED_IMAGE": os.path.join(soc_workdir, FLASH_BIN),
            "LOG_MKIMAGE": os.path.join(soc_workdir, f"mkimage-{board_args["target"]}.log"),
        }
        sign_cmd = ["bash", sign_script, "-t", board_args["target"]]

        log.info("Signing bootloader container with CST")

        sign_print = (" ".join([f"{key}={val}" for key, val in sign_extra_env.items()]) + " " +
                      shlex.join(sign_cmd))
        print()
        log.info(sign_print)
        print()
        sign_output = subprocess.check_output(sign_cmd, text=True,
                                              env=(os.environ | sign_extra_env),
                                              stderr=subprocess.STDOUT)
        log.info(sign_output)

    except subprocess.CalledProcessError as exc:
        raise TorizonCoreBuilderError(exc.output.strip()) from exc

    log.info("Bootloader container signed successfully.")

    fuse_script = check_if_file_exists(FUSE_CMD_SCRIPT, soc_workdir)
    script_env = {"TDX_IMX_HAB_CST_SRK_FUSE": cst_args["srk_fuse"]}
    subprocess.check_output(["bash", fuse_script, board_args["soc"],
                             os.path.join(soc_workdir, FUSE_CMD_TXT_NAME), FUSE_TEMPLATES_DIR],
                            text=True, env=(os.environ | script_env), stderr=subprocess.STDOUT)


def check_basic_signing_prerequisites():
    """
    Check if the unpacked Torizon OS image in Toradex Easy Installer format has the minimum
    requirements necessary for the signing feature
    """

    storage_dir = get_storage_dir()
    img_major, _, _ = get_tezi_image_version(os.path.join(storage_dir, "tezi"))
    if img_major is None:
        raise InvalidArgumentError("Unable to determine unpacked image version. Aborting.")

    if img_major < 7:
        raise InvalidArgumentError("Feature only supported on Torizon OS 7 images. Aborting.")

    log.debug("Checking if the unpacked image has the kernel in FIT format...")

    unpacked_kernel_path = kernel.find_kernel_in_sysroot()
    if not is_file_type_fit(unpacked_kernel_path):
        raise InvalidArgumentError(
            "Unpacked image does not have the kernel in FIT format. Aborting.")

    log.info("Found kernel in FIT format.")


def check_unpacked_tezi_imx_signing_support(secboot_tech):
    """
    Check if TorizonCore Builder can sign the i.MX bootloader of the given
    Toradex Easy Installer image

    :param secboot_tech: Secure Boot technology compatible with the image.
    :returns: The name of the machine compatible with the image
    """

    storage_dir = get_storage_dir()
    tezi_dir = os.path.join(storage_dir, "tezi")

    initial_env_filename = get_env_filename(tezi_dir)
    initial_env = os.path.join(tezi_dir, initial_env_filename)

    with open(initial_env, "r", encoding="utf-8") as file:
        env = file.read()

    board = find_board(env)
    log.info(f"Detected image for machine \"{board}\".")

    if SECBOOT_TECH_PER_MACHINE.get(board) != secboot_tech:
        raise InvalidStateError(
            f"Hardware type \"{board}\" is not compatible with {secboot_tech.upper()}. Aborting.")

    if secboot_tech == "hab":
        supported_machines = HAB_SIGNING_SUPPORTED_MACHINES
    elif secboot_tech == "ahab":
        supported_machines = AHAB_SIGNING_SUPPORTED_MACHINES
    else:
        raise InvalidStateError(f"Unsupported Secure Boot technology: {secboot_tech}. Aborting.")

    if board not in supported_machines:
        raise InvalidStateError(
            "TorizonCore Builder doesn't support signing the bootloader of images for "
            f"\"{board}\", which supports {secboot_tech.upper()}. Aborting.\n"
            f"Currently supported machines: {', '.join(supported_machines)}")

    check_basic_signing_prerequisites()
    return board


def check_cst_dir(secboot_tech, abs_cst_dir, cst_args):
    """Check if the user-provided CST directory tree has the expected key/certificate files

    :param abs_cst_dir: Absolute path to CST directory tree
    :param cst_args: Dictionary with CST parameters
    """

    cst_crts_dir = os.path.join(abs_cst_dir, "crts")
    if not os.path.isdir(cst_crts_dir):
        raise FileContentMissing("Directory 'crts' not found in provided CST directory. Aborting.")

    srk_crt = make_srk_cert_name(cst_args["crypto"], cst_args["key_size"],
                                 cst_args["key_exp"], cst_args["dig_algo"],
                                 cst_args["srk_index"], cst_args["srk_no_ca"])

    if secboot_tech == "hab":
        cst_args["csf_crt"] = make_sub_cert_name("CSF",
                                                 cst_args["crypto"], cst_args["key_size"],
                                                 cst_args["key_exp"], cst_args["dig_algo"],
                                                 cst_args["srk_index"], cst_args["srk_no_ca"])
        cst_args["img_crt"] = make_sub_cert_name("IMG",
                                                 cst_args["crypto"], cst_args["key_size"],
                                                 cst_args["key_exp"], cst_args["dig_algo"],
                                                 cst_args["srk_index"], cst_args["srk_no_ca"])

        cst_args["csf_crt"] = check_if_file_exists(cst_args["csf_crt"], cst_crts_dir)
        cst_args["img_crt"] = check_if_file_exists(cst_args["img_crt"], cst_crts_dir)

    if secboot_tech == "ahab":
        cst_args["sgk_crt"] = make_sub_cert_name("SGK",
                                                 cst_args["crypto"], cst_args["key_size"],
                                                 cst_args["key_exp"], cst_args["dig_algo"],
                                                 cst_args["srk_index"], cst_args["srk_no_ca"])
        cst_args["sgk_crt"] = check_if_file_exists(cst_args["sgk_crt"], cst_crts_dir)

    cst_args["srk_crt"] = check_if_file_exists(srk_crt, cst_crts_dir)
    cst_args["srk_table"] = check_if_file_exists(cst_args["srk_table"], cst_crts_dir)
    cst_args["srk_fuse"] = check_if_file_exists(cst_args["srk_fuse"], cst_crts_dir)


def sign_imx_setup(secboot_tech, kernel_key_dir, kernel_key_name, cst_dir, cst_args):
    """Setup secure boot work directory for HAB/AHAB-compatible images.

    :param secboot_tech: Secure Boot technology compatible with the image.
    :param kernel_key_dir: Path to directory with the key to sign the kernel FIT image
    :param kernel_key_name: Name of the provided kernel key
    :param cst_dir: Path to CST directory tree
    :param cst_args: Dictionary with CST parameters
    """

    if kernel_key_dir:
        check_if_file_exists(f"{kernel_key_name}.key", kernel_key_dir)
        check_if_file_exists(f"{kernel_key_name}.crt", kernel_key_dir)

    board = check_unpacked_tezi_imx_signing_support(secboot_tech)

    # Using absolute path as the signing script will be executed relative from its own directory
    cst_dir = os.path.abspath(cst_dir)

    log.info("Attempting to sign the bootloader container with the following options:")
    log.info(f"- Key type: {cst_args['crypto']}")
    log.info(f"- Key length: {cst_args['key_size']}")
    if cst_args['crypto'] == "rsa":
        log.info(f"- Key exponent: {cst_args['key_exp']}")
    log.info(f"- Digest algorithm: {cst_args['dig_algo']}")
    log.info(f"- SRK index: {cst_args['srk_index']}")
    log.info(f"- SRK table filename: {os.path.basename(cst_args['srk_table'])}")
    log.info(f"- SRK fuse filename: {os.path.basename(cst_args['srk_fuse'])}")
    log.info(f"- SRK CA flag disabled: {'YES' if cst_args['srk_no_ca'] else 'NO'}")

    check_cst_dir(secboot_tech, cst_dir, cst_args)

    storage_dir = get_storage_dir()
    tezi_dir = os.path.join(storage_dir, "tezi")

    signing_binaries_file = check_if_file_exists(DEFAULT_TCB_SIGNING_FILES_TARNAME, tezi_dir)

    # Check if secure boot work directory exists, and if so, remove it
    # so we have a clean work directory
    if os.path.isdir(SECURE_BOOT_WORKDIR):
        shutil.rmtree(SECURE_BOOT_WORKDIR)

    os.mkdir(SECURE_BOOT_WORKDIR)
    untar_dst = SECURE_BOOT_WORKDIR

    # For AHAB, extract the files in a directory named after the SoC as
    # required to build the bootloader container with imx-mkimage.
    if secboot_tech == "ahab":
        untar_dst = os.path.join(SECURE_BOOT_WORKDIR, AHAB_SIGNING_SUPPORTED_MACHINES[board]["soc"])
        os.mkdir(os.path.join(SECURE_BOOT_WORKDIR, untar_dst))

    tar_compress_options = get_tar_compress_program_options(signing_binaries_file)
    if signing_binaries_file.endswith(".tar") or tar_compress_options:
        tarcmd = [
            "tar",
            "-xf", signing_binaries_file,
            "-C", untar_dst,
        ] + tar_compress_options
        log.debug(f"Running tar command: {shlex.join(tarcmd)}")
        subprocess.check_output(tarcmd, stderr=subprocess.STDOUT)

    return board


def sign_bootloader_hab(kernel_key_dir, kernel_key_name, kernel_key_algo, cst_dir, cst_args):
    """Sign bootloader container of a HAB-compatible image in input_dir.

    :param kernel_key_dir: Path to directory with the key to sign the kernel FIT image
    :param kernel_key_name: Name of the provided kernel key
    :param kernel_key_algo: Pair of hashing and crypto algorithms used to sign the kernel
    :param cst_dir: Path to CST directory tree
    :param cst_args: Dictionary with CST parameters
    """

    board = sign_imx_setup("hab", kernel_key_dir, kernel_key_name, cst_dir, cst_args)

    uboot_config_path = check_if_file_exists(UBOOT_CONFIG_FILE, SECURE_BOOT_WORKDIR)
    with open(uboot_config_path, "r", encoding="utf-8") as uboot_config_file:
        dt_of_list = re.search(r'CONFIG_OF_LIST="(.*)"', uboot_config_file.read())

    if dt_of_list is not None:
        dt_of_list = dt_of_list.group(1).split()
    else:
        raise InvalidStateError("U-Boot config file does not contain CONFIG_OF_LIST. Aborting.")

    if kernel_key_dir:
        uboot_dtb = check_if_file_exists(UBOOT_DTB, SECURE_BOOT_WORKDIR)
        # If a signature node is already present in U-Boot DTB, delete it
        # before adding the public key
        sig_removal_status = remove_dtb_node(uboot_dtb, "/signature")
        if sig_removal_status == "FDT_ERR_NOTFOUND":
            log.info("No previous signature node found in U-Boot DTB.")
        else:
            log.info("Removed previous signature node in U-Boot DTB.")
        # Same for all CONFIG_OF_LIST DTBs (assumed to be in UBOOT_DTBS_DIR)
        dtb_of_path = os.path.join(SECURE_BOOT_WORKDIR, UBOOT_DTBS_DIR)
        remove_signature_node_in_dtbs(dtb_of_path, dt_of_list)

        add_kernel_pubkey_to_dtb(uboot_dtb, kernel_key_dir, kernel_key_name, kernel_key_algo)
        if KERNEL_SIGNING_SUPPORTED_MACHINES[board] == "imx8m":
            copy_sig_node_to_config_of_list(SECURE_BOOT_WORKDIR, board)

    assemble_flash_bin_with_binman(SECURE_BOOT_WORKDIR, dt_of_list, BINMAN_OUTPUT_DIR)

    run_hab_signing_script(FLASH_BIN_SIGNING_DIR, uboot_config_path, BINMAN_OUTPUT_DIR, board,
                           cst_dir, cst_args)

    # Copy resulting bootloader container binary with the correct filename and fusing instructions
    # text file to SIGNED_BOOTLOADER_ARTIFACTS_DIR
    if os.path.isdir(SIGNED_BOOTLOADER_ARTIFACTS_DIR):
        shutil.rmtree(SIGNED_BOOTLOADER_ARTIFACTS_DIR)

    os.mkdir(SIGNED_BOOTLOADER_ARTIFACTS_DIR)

    shutil.copy2(os.path.join(FLASH_BIN_SIGNING_DIR, FLASH_BIN),
                 os.path.join(SIGNED_BOOTLOADER_ARTIFACTS_DIR, BOOTLOADER_CONTAINER_NAME[board]))
    shutil.copy2(os.path.join(FLASH_BIN_SIGNING_DIR, FUSE_CMD_TXT_NAME),
                 SIGNED_BOOTLOADER_ARTIFACTS_DIR)

    # Tar the updated contents of the signing binaries to SIGNED_BOOTLOADER_ARTIFACTS_DIR,
    # excluding work directories
    tarcmd = [
        "tar", "--xattrs", "--xattrs-include=*", "--owner=0", "--group=0",
        "-C", SECURE_BOOT_WORKDIR,
        "--exclude", os.path.basename(BINMAN_OUTPUT_DIR),
        "-czf", os.path.join(SIGNED_BOOTLOADER_ARTIFACTS_DIR, DEFAULT_TCB_SIGNING_FILES_TARNAME),
        "."
    ]
    subprocess.check_output(tarcmd, stderr=subprocess.STDOUT)


def _find_ahab_ap_image(data, ap_core_id, image_name):
    """Find the AP image entry of an AHAB boot container image (container format v1)

    The containers are walked the way mkimage_imx8 lays them out: the first header is at the
    start of the image, and each next one at the previous offset plus its length rounded up to
    the container alignment (get_container_image_start_pos() in imx-mkimage). The offset of the
    container holding the AP image is therefore never assumed: it depends on the SECO
    container(s) in front of it.

    :param data: Contents of the boot container image
    :param ap_core_id: Core ID of the AP image entry
    :param image_name: Name of the image, for error messages
    :returns: Tuple (container offset, image entry), as unpacked by AHAB_V1_IMAGE_ENTRY
    """

    base = 0
    while True:
        if base + AHAB_V1_CONTAINER_HEADER.size > len(data):
            raise InvalidDataError(
                f"Reached the end of {image_name} without finding an AHAB container with an AP "
                "image. Aborting.")

        version, length, tag, _, _, _, num_images, _, _ = \
            AHAB_V1_CONTAINER_HEADER.unpack_from(data, base)
        if tag == AHAB_V2_CONTAINER_TAG and version == AHAB_V2_CONTAINER_VERSION:
            raise InvalidDataError(
                f"{image_name} has an AHAB container in format v2 at offset {base:#x}, which "
                "TorizonCore Builder cannot read yet. Aborting.")
        if (tag != AHAB_V1_CONTAINER_TAG or version != AHAB_V1_CONTAINER_VERSION or
                num_images == 0 or length == 0):
            raise InvalidDataError(
                f"No valid AHAB container header at offset {base:#x} of {image_name} (tag "
                f"{tag:#x}, version {version}, length {length:#x}, {num_images} images), and "
                "no AP image found before it. Aborting.")

        entries_start = base + AHAB_V1_CONTAINER_HEADER.size
        if entries_start + num_images * AHAB_V1_IMAGE_ENTRY.size > len(data):
            raise InvalidDataError(
                f"The image array of the AHAB container at offset {base:#x} of {image_name} "
                "goes past the end of the file. Aborting.")

        for index in range(num_images):
            entry = AHAB_V1_IMAGE_ENTRY.unpack_from(
                data, entries_start + index * AHAB_V1_IMAGE_ENTRY.size)
            flags = entry[4]
            if (flags & AHAB_V1_IMAGE_TYPE_MASK == AHAB_V1_IMAGE_TYPE_EXECUTABLE and
                    (flags >> AHAB_V1_IMAGE_CORE_SHIFT) & AHAB_V1_IMAGE_CORE_MASK == ap_core_id):
                log.debug(f"Found the AP image in the AHAB container at offset {base:#x} of "
                          f"{image_name} (image {index}, flags {flags:#x}).")
                return base, entry

        # Where mkimage_imx8 puts the next container
        base += -(-length // AHAB_V1_CONTAINER_ALIGNMENT) * AHAB_V1_CONTAINER_ALIGNMENT


def _ahab_ap_image_range(data, ap_core_id, image_name):
    """Locate the AP image of an AHAB boot container image (format v1) and check its hash

    :param data: Contents of the boot container image
    :param ap_core_id: Core ID of the AP image entry
    :param image_name: Name of the image, for error messages
    :returns: Tuple (start, end) of the AP image in data
    """

    base, (offset, size, _, _, flags, _, digest, _) = \
        _find_ahab_ap_image(data, ap_core_id, image_name)

    ap_start = base + offset
    ap_end = ap_start + size
    if ap_end > len(data):
        raise InvalidDataError(
            f"The AP image of {image_name} goes past the end of the file. Aborting.")

    hash_type = (flags >> AHAB_V1_IMAGE_HASH_SHIFT) & AHAB_V1_IMAGE_HASH_MASK
    hash_name = AHAB_V1_IMAGE_HASH_TYPES.get(hash_type)
    if hash_name is None:
        raise InvalidDataError(
            f"The AP image of {image_name} has an unsupported hash type ({hash_type}) or is "
            "encrypted, so its U-Boot cannot be read. Aborting.")

    # Confirms that the offset and size really describe the AP image.
    calc = hashlib.new(hash_name, data[ap_start:ap_end]).digest()
    if digest[:len(calc)] != calc:
        raise InvalidDataError(
            f"The AP image of {image_name} does not match the {hash_name} hash in its "
            "container. Aborting.")

    return ap_start, ap_end


def find_uboot_dtb_in_ahab_image(image_path, uboot_nodtb_path, board):
    """Read the U-Boot control DTB from the AP image of an AHAB boot container image

    Only container format v1 is read (see AHAB_V1_CONTAINER_TAG); an image in another format
    stops with an error. Support for one would go in the helpers this function calls.

    The chain is: the container with the AP image (see _find_ahab_ap_image) -> the AP image,
    whose offset and size are confirmed by its hash (_ahab_ap_image_range) -> u-boot-nodtb.bin
    at the offset where soc.mak puts it in the AP image, compared with the copy in the signing
    files -> the DTB right after it, sized by its own header. Nothing is found by searching for
    a magic number, and the function stops with an error rather than guessing when any step
    does not hold.

    :param image_path: Path to the boot container image (imx-boot of the unpacked image)
    :param uboot_nodtb_path: Path to the u-boot-nodtb.bin of the signing files
    :param board: Name of the machine, a key of AHAB_SIGNING_SUPPORTED_MACHINES
    :returns: The DTB blob
    """

    layout = AHAB_SIGNING_SUPPORTED_MACHINES[board]
    image_name = os.path.basename(image_path)

    with open(image_path, "rb") as image_file:
        data = image_file.read()
    with open(uboot_nodtb_path, "rb") as nodtb_file:
        nodtb = nodtb_file.read()

    ap_start, ap_end = _ahab_ap_image_range(data, layout["ap_core_id"], image_name)

    # Also catches signing files and a bootloader that come from different builds.
    uboot_start = ap_start + layout["uboot_offset_in_ap"]
    if data[uboot_start:uboot_start + len(nodtb)] != nodtb:
        raise InvalidDataError(
            f"The U-Boot in {image_name} is not the {UBOOT_BIN_NODTB} of "
            f"{DEFAULT_TCB_SIGNING_FILES_TARNAME}, so they do not come from the same build. "
            "Aborting.")

    dtb_start = uboot_start + len(nodtb)
    dtb_header = data[dtb_start:dtb_start + FDT_HEADER_SIZE]
    if len(dtb_header) < FDT_HEADER_SIZE or not dtb_header.startswith(DTB_MAGIC):
        raise InvalidDataError(
            f"No U-Boot DTB found after {UBOOT_BIN_NODTB} in {image_name}. Aborting.")

    dtb_end = dtb_start + int.from_bytes(dtb_header[len(DTB_MAGIC):], "big")
    if dtb_end > ap_end:
        raise InvalidDataError(
            f"The U-Boot DTB in {image_name} goes past the end of the AP image. Aborting.")

    log.debug(f"Found the U-Boot DTB at offset {dtb_start:#x} of {image_name} "
              f"({dtb_end - dtb_start} bytes).")
    return data[dtb_start:dtb_end]


def recover_kernel_key_from_ahab_image(image_path, uboot_nodtb_path, board, keys_dir):
    """Recover the key that verifies the kernel from the bootloader of the image being signed

    Used when the user passes no key of their own: the key is read from the U-Boot DTB inside
    the input AHAB boot container. Like on K3, only an RSA key is read, and only the first one
    under /signature.

    :param image_path: Path to the boot container image (imx-boot of the unpacked image)
    :param uboot_nodtb_path: Path to the u-boot-nodtb.bin of the signing files
    :param board: Name of the machine, a key of AHAB_SIGNING_SUPPORTED_MACHINES
    :param keys_dir: Path to the directory to write the recovered key to
    :returns: Dictionary describing the key, with the certificate written to keys_dir
    """

    dtb = find_uboot_dtb_in_ahab_image(image_path, uboot_nodtb_path, board)

    key = read_verification_key(dtb)
    if not key:
        raise InvalidArgumentError(
            "Could not find the key that the bootloader of this image verifies the kernel "
            "with, so there is nothing to carry over to the signed bootloader. Aborting.\n"
            "Please pass --kernel-key (and --kernel-key-dir) to say which key to use.")

    return stage_recovered_key(key, keys_dir)


def prepare_ahab_uboot_dtb(soc_workdir, board, kernel_key_dir, kernel_key_name, kernel_key_algo):
    """Write the U-Boot DTB of the signed bootloader, with the key that verifies the kernel

    The DTB always starts as a copy of the one without a key shipped in the signing files, so
    the result is the same as what the Yocto build produces. Without a key of the user's, the
    one the input bootloader verifies the kernel with is carried over. It is read from the
    bootloader of the unpacked image, never from the output of an earlier run, so running the
    command twice gives the same result.

    :param soc_workdir: Path to the imx-mkimage SoC work directory holding the signing files
    :param board: Name of the machine, a key of AHAB_SIGNING_SUPPORTED_MACHINES
    :param kernel_key_dir: Path to directory with the key to sign the kernel FIT image
    :param kernel_key_name: Name of the provided kernel key; None to carry over the image's key
    :param kernel_key_algo: Pair of hashing and crypto algorithms used to sign the kernel
    """

    recovered_key = None
    if kernel_key_name is None:
        tezi_dir = os.path.join(get_storage_dir(), "tezi")
        kernel_key_dir = os.path.join(SECURE_BOOT_WORKDIR, "recovered_key")
        os.makedirs(kernel_key_dir, exist_ok=True)
        recovered_key = recover_kernel_key_from_ahab_image(
            check_if_file_exists(BOOTLOADER_CONTAINER_NAME[board], tezi_dir),
            check_if_file_exists(UBOOT_BIN_NODTB, soc_workdir), board, kernel_key_dir)

    uboot_dtb = os.path.join(soc_workdir, UBOOT_DTB)
    shutil.move(check_if_file_exists(UBOOT_DTB_NOKEYS, soc_workdir), uboot_dtb)

    if recovered_key:
        add_recovered_pubkey_to_dtb(uboot_dtb, recovered_key, kernel_key_dir)
    else:
        add_kernel_pubkey_to_dtb(uboot_dtb, kernel_key_dir, kernel_key_name, kernel_key_algo)


def sign_bootloader_ahab(kernel_key_dir, kernel_key_name, kernel_key_algo, cst_dir, cst_args):
    """Sign bootloader container of an AHAB-compatible image in input_dir.

    :param kernel_key_dir: Path to directory with the key to sign the kernel FIT image
    :param kernel_key_name: Name of the provided kernel key; when None, the key already in the
                            bootloader of the image is carried over
    :param kernel_key_algo: Pair of hashing and crypto algorithms used to sign the kernel
    :param cst_dir: Path to CST directory tree
    :param cst_args: Dictionary with CST parameters
    """

    board = sign_imx_setup("ahab", kernel_key_dir, kernel_key_name, cst_dir, cst_args)
    soc_workdir = os.path.join(SECURE_BOOT_WORKDIR, AHAB_SIGNING_SUPPORTED_MACHINES[board]["soc"])

    prepare_ahab_uboot_dtb(soc_workdir, board, kernel_key_dir, kernel_key_name, kernel_key_algo)

    uboot_bin = os.path.join(soc_workdir, UBOOT_BIN_WITHDTB)
    # Create u-boot.bin from u-boot-nodtb.bin and u-boot.dtb
    # cat u-boot-nodtb.bin u-boot.dtb > u-boot.bin
    with (open(uboot_bin, "wb") as dst,
          open(check_if_file_exists(UBOOT_BIN_NODTB, soc_workdir), "rb") as nodtb,
          open(check_if_file_exists(UBOOT_DTB, soc_workdir), "rb") as dtb):
        dst.write(nodtb.read())
        dst.write(dtb.read())

    # Rename bl31-*.bin to bl31.bin as required by imx-mkimage
    shutil.move(check_if_file_exists(ATF_BIN_GLOB, soc_workdir),
                os.path.join(soc_workdir, ATF_BIN))

    fw_dir = os.path.join(soc_workdir, SIGNING_FILES_FW_DIR)
    if not os.path.isdir(fw_dir):
        raise FileContentMissing(f"Could not find {SIGNING_FILES_FW_DIR}/ in "
                                 f"{DEFAULT_TCB_SIGNING_FILES_TARNAME}. Aborting.")
    # Move firmware files to soc_workdir
    shutil.copytree(fw_dir, soc_workdir, copy_function=shutil.move, dirs_exist_ok=True)
    shutil.rmtree(fw_dir)

    mkimage_hash_txt = os.path.join(soc_workdir, IMX_MKIMAGE_HASH_TXT)
    mkimage_hash_ref = os.path.join(soc_workdir, IMX_MKIMAGE_REF_TXT)
    # Rename Yocto build IMX_MKIMAGE_HASH_TXT to IMX_MKIMAGE_REF_TXT
    if os.path.isfile(mkimage_hash_txt):
        shutil.move(mkimage_hash_txt, mkimage_hash_ref)

    # Merge imx-mkimage directory tree into SECURE_BOOT_WORKDIR
    shutil.copytree(IMX_MKIMAGE_DIR, SECURE_BOOT_WORKDIR, dirs_exist_ok=True)

    assemble_flash_bin_with_imx_mkimage(soc_workdir, board)

    run_ahab_signing_script(soc_workdir,  board, cst_dir, cst_args)

    # Copy resulting bootloader container binary with the correct filename and fusing instructions
    # text file to SIGNED_BOOTLOADER_ARTIFACTS_DIR
    if os.path.isdir(SIGNED_BOOTLOADER_ARTIFACTS_DIR):
        shutil.rmtree(SIGNED_BOOTLOADER_ARTIFACTS_DIR)

    os.mkdir(SIGNED_BOOTLOADER_ARTIFACTS_DIR)

    shutil.copy2(os.path.join(soc_workdir, f"{FLASH_BIN}-signed"),
                 os.path.join(SIGNED_BOOTLOADER_ARTIFACTS_DIR, BOOTLOADER_CONTAINER_NAME[board]))
    shutil.copy2(os.path.join(soc_workdir, FUSE_CMD_TXT_NAME),
                 SIGNED_BOOTLOADER_ARTIFACTS_DIR)


def check_unpacked_tezi_kernel_signing_support():
    """Check if TorizonCore Builder can sign the kernel of the unpacked TEZI image."""

    storage_dir = get_storage_dir()
    tezi_dir = os.path.join(storage_dir, "tezi")

    initial_env_filename = get_env_filename(tezi_dir)
    initial_env = os.path.join(tezi_dir, initial_env_filename)

    with open(initial_env, "r", encoding="utf-8") as file:
        env = file.read()

    board = find_board(env)
    log.info(f"Detected image for machine \"{board}\".")

    if board not in KERNEL_SIGNING_SUPPORTED_MACHINES:
        raise InvalidStateError(
            f"TorizonCore Builder doesn't support signing the kernel of images for \"{board}\". "
            "Aborting.\n"
            f"Currently supported machines: {', '.join(KERNEL_SIGNING_SUPPORTED_MACHINES)}")

    check_basic_signing_prerequisites()


def update_fit_configs_keyname(fit_path, key_name):
    """Update the 'key-name-hint' property of all config nodes in /configurations with a new value

    :param fit_path: Path to signed FIT image
    :param key_name: New value of key-name-hint
    """

    fit_dir, fit_filename = os.path.split(fit_path)

    update_keyname_script = os.path.join(SECURE_BOOT_FILES_DIR, UPDATE_FIT_CONFIGS_KEYNAME_SCRIPT)
    script_extra_env = {"PREFIX": fit_dir}

    log.info(f"Updating FIT image configurations to be signed with key name \"{key_name}\".")
    try:
        subprocess.check_output(["bash", update_keyname_script, fit_filename, key_name],
                                text=True, env=(os.environ | script_extra_env),
                                stderr=subprocess.STDOUT)
    except subprocess.CalledProcessError as exc:
        raise TorizonCoreBuilderError(
            f"Error when running {update_keyname_script}") from exc


def overwrite_file_contents(src_file, dst_file):
    """Overwrite the contents of dst_file file with that of src_file."""
    with open(src_file, "rb") as fsrc:
        with open(dst_file, "r+b") as fdst:
            fdst.truncate(0)
            shutil.copyfileobj(fsrc, fdst)
            fdst.flush()


def update_ostree_key_in_initramfs(fit_path, ostree_key):
    """Update the initramfs inside the kernel FIT image with passed OSTree key.

    :param fit_path: Path to kernel FIT image.
    :param ostree_key: `OSTreeKey` object containing keys information from where the
        path to the public key will be taken.
    """

    pubk_file = ostree_key.get_pub_key_path()
    log.debug("Updating kernel FIT image at '%s' with specified key file '%s'.",
              fit_path, pubk_file)

    # Change the kernel FIT image in place (notice src_file == dst_file).
    with UnpackedInitramfs(source="fixed",
                           src_file=fit_path, dst_file=fit_path) as irfs_obj:
        irfs_path = irfs_obj.get_path()

        binding_key_file = os.path.join(irfs_path, OSTREE_ROOT_BINDING_KEY_PATH)
        if not os.path.isfile(binding_key_file):
            raise InvalidDataError(
                "The root binding key file could not be found inside the initramfs (ramdisk); "
                "this indicates a problem with the image being customized. Please make sure "
                "the image was built with the root filesystem protection enabled. If this "
                "image was obtained from Toradex, please get in touch with Toradex support.")

        # Overwrite the file in the initramfs; to keep permissions/attributes we only replace
        # its contents.
        log.debug("Overwriting binding key '%s' in initramfs.", OSTREE_ROOT_BINDING_KEY_PATH)
        overwrite_file_contents(pubk_file, binding_key_file)

    log.info("Public OSTree binding key successfully updated in initramfs.")


def sign_kernel_with_mkimage(kernel_fitimage_path, kernel_key_dir, kernel_key_algo):
    """Sign the kernel FIT image with mkimage.

    :param kernel_fitimage_path: Path to the FIT image
    :param kernel_key_dir: Path to directory with the key to sign the kernel
    :param kernel_key_algo: Pair of hashing and crypto algorithms used to sign the kernel
    """

    log.info("Signing kernel FIT image with mkimage; algorithm: %s.", kernel_key_algo)
    mkimage_output = run_mkimage(
        ["-F", "-o", kernel_key_algo, "-k", kernel_key_dir, "-r", kernel_fitimage_path],
        loglevel=logging.INFO)

    sig_match = re.search(r"Signature written to '(.*)'", mkimage_output, re.IGNORECASE)

    if sig_match:
        log.info("Signature written to '%s'.", sig_match.group(1))
        log.info("Kernel FIT image signed successfully with key in '%s'.", kernel_key_dir)
    else:
        raise InvalidStateError(
            "Could not confirm if mkimage correctly signed the kernel FIT image. Aborting.")


def sign_kernel(*, kernel_changes_dir, key_dir, key_algo, key_name, ostree_key=None):
    """Sign kernel FIT image of unpacked Easy Installer image in storage

    :param kernel_changes_dir: Path to directory with all kernel changes to be committed
    :param key_dir: Path to directory with the key to sign the kernel FIT image
    :param key_algo: Pair of hashing and crypto algorithms used to sign the kernel
    :param key_name: Name of the provided key
    :param ostree_key: `OSTreeKey` object or None if no signing key update is required
    """

    check_if_file_exists(f"{key_name}.key", key_dir)
    check_unpacked_tezi_kernel_signing_support()

    # Ensure we have a clean secure boot work directory.
    if os.path.isdir(SECURE_BOOT_WORKDIR):
        shutil.rmtree(SECURE_BOOT_WORKDIR)
    os.mkdir(SECURE_BOOT_WORKDIR)

    # Determine final destination of kernel binary.
    kernel_subdir = kernel.get_kernel_subdir()
    kernel_dst_dir = os.path.join(kernel_changes_dir, kernel_subdir)
    kernel_dst_path = os.path.join(kernel_dst_dir, KERNEL_FIT_FILENAME)

    # Select kernel and copy it to the work directory.
    kernel_workdir_path = os.path.join(SECURE_BOOT_WORKDIR, KERNEL_FIT_FILENAME)
    if os.path.exists(kernel_dst_path):
        kernel_src_path = kernel_dst_path
        log.debug("Taking customized kernel from '%s' for signing.", kernel_src_path)
    else:
        kernel_src_path = kernel.find_kernel_in_sysroot()
        log.debug("Taking original kernel from '%s' for signing.", kernel_src_path)
    shutil.copy2(kernel_src_path, kernel_workdir_path)

    # Update key names and re-sign the kernel in the work directory.
    update_fit_configs_keyname(kernel_workdir_path, key_name)

    # Update initramfs with public ostree key (used for rootfs validation).
    if ostree_key is not None:
        update_ostree_key_in_initramfs(kernel_workdir_path, ostree_key)
    else:
        log.info("Skipping initramfs update: OSTree keys not specified.")

    sign_kernel_with_mkimage(kernel_workdir_path, key_dir, key_algo)

    # Store finalized kernel into the "changes" directory.
    os.makedirs(kernel_dst_dir, exist_ok=True)
    shutil.copy2(kernel_workdir_path, kernel_dst_path)

    log.info("Kernel in unpacked Torizon OS image signed successfully!")
