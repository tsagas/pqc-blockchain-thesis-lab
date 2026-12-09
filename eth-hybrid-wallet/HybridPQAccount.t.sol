// SPDX-License-Identifier: BSD-3-Clause
pragma solidity ^0.8.25;

import {Test, console2} from "forge-std/Test.sol";
import {PythonSigner} from "./vendor/ZKNOX_PythonSigner.sol";
import {deployF1600_170} from "./ZZZ_FastKeccak170.sol";
import {MLDSA44Verifier} from "../src/MLDSA44Verifier.sol";
import {HybridPQAccount} from "../src/HybridPQAccount.sol";

contract GasMeteredPrecompile {
    uint256 public immutable targetGas;
    constructor(uint256 _targetGas) {
        targetGas = _targetGas;
    }
    fallback(bytes calldata) external returns (bytes memory) {
        uint256 start = gasleft();
        uint256 burn = targetGas;
        while (start - gasleft() < burn) {}
        return abi.encode(uint256(1));
    }
}

contract HybridPQAccountTest is Test {
    uint256 constant ECDSA_PRIVKEY = 0xA11CE;
    address ecdsaAddr;
    bytes32 constant USER_OP_HASH = keccak256("ERC4337_SAMPLE_USEROP_2026");
    string constant PY = "pythonref/myenv/bin/python";
    string constant PKGEN = "tools/fixtures/e2e_pk.py";
    string constant SEED2 = "cafecafecafecafecafecafecafecafecafecafecafecafecafecafecafecafe";

    MLDSA44Verifier verifier;
    PythonSigner pythonSigner;
    address pkBlobAddr;
    bytes compressedPk44;
    bytes validMldsaSig44;
    bytes validEcdsaSig;

    HybridPQAccount accPhaseA;
    HybridPQAccount accPhaseB8051;
    HybridPQAccount accPhaseB8355_44;
    HybridPQAccount accPhaseB8355_65;
    HybridPQAccount accPhaseB8355_87;

    function _deployData(bytes memory data) internal returns (address ptr) {
        bytes memory initCode = abi.encodePacked(
            bytes1(0x61), uint16(data.length), hex"600e600039", bytes1(0x61), uint16(data.length), hex"6000f3", data
        );
        assembly ("memory-safe") {
            ptr := create(0, add(initCode, 32), mload(initCode))
        }
        require(ptr != address(0), "pk data contract deploy failed");
    }

    function setUp() public {
        ecdsaAddr = vm.addr(ECDSA_PRIVKEY);
        verifier = new MLDSA44Verifier(deployF1600_170());
        pythonSigner = new PythonSigner();

        string[] memory pkCmd = new string[](4);
        pkCmd[0] = PY;
        pkCmd[1] = PKGEN;
        pkCmd[2] = "seed";
        pkCmd[3] = SEED2;
        bytes memory rawBlob = vm.ffi(pkCmd);
        pkBlobAddr = _deployData(bytes.concat(hex"00", rawBlob));

        compressedPk44 = new bytes(1312);
        for (uint256 i = 0; i < 1312; i++) {
            compressedPk44[i] = bytes1(uint8((i * 7 + 3) & 0xff));
        }

        bytes32 mPrime = keccak256(
            abi.encodePacked("ETH_HYB_MLDSA_V1", USER_OP_HASH, ecdsaAddr, keccak256(compressedPk44))
        );

        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ECDSA_PRIVKEY, mPrime);
        validEcdsaSig = abi.encodePacked(r, s, v);

        (bytes memory cTilde, bytes memory z, bytes memory hh) =
            pythonSigner.sign("pythonref", vm.toString(mPrime), "NIST", SEED2);
        validMldsaSig44 = abi.encodePacked(cTilde, z, hh);
        assertEq(validMldsaSig44.length, 2420, "sig length must be 2420");

        accPhaseA = new HybridPQAccount(
            address(this), ecdsaAddr, compressedPk44, pkBlobAddr, address(verifier),
            HybridPQAccount.BackendMode.PHASE_A_BYTECODE
        );
        GasMeteredPrecompile pre8051 = new GasMeteredPrecompile(4500);
        accPhaseB8051 = new HybridPQAccount(
            address(this), ecdsaAddr, compressedPk44, pkBlobAddr, address(pre8051),
            HybridPQAccount.BackendMode.PHASE_B_EIP8051_EXPANDED
        );
        GasMeteredPrecompile pre44 = new GasMeteredPrecompile(6500);
        accPhaseB8355_44 = new HybridPQAccount(
            address(this), ecdsaAddr, compressedPk44, address(0), address(pre44),
            HybridPQAccount.BackendMode.PHASE_B_EIP8355_COMPRESSED
        );
    }

    function test_01_ClassicalECDSAOnly_Baseline() public view {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ECDSA_PRIVKEY, USER_OP_HASH);
        bytes memory rawEcdsa = abi.encodePacked(r, s, v);
        uint256 g0 = gasleft();
        uint256 res = accPhaseA.validateClassicalOnly(USER_OP_HASH, rawEcdsa);
        uint256 used = g0 - gasleft();
        console2.log("Classical ECDSA validateUserOp call gas:", used);
        assertEq(res, 0);
    }

    function test_02_PhaseA_HybridAND_PureEVM_ValidAndNegative() public view {
        uint256 g0 = gasleft();
        uint256 res = accPhaseA.validateHybridSignature(USER_OP_HASH, validEcdsaSig, validMldsaSig44);
        uint256 used = g0 - gasleft();
        console2.log("Phase A Hybrid AND (ECDSA + Fireblocks SWAR ML-DSA-44) call gas:", used);
        assertEq(res, 0, "Phase A hybrid valid signature must succeed");

        bytes memory badPq = bytes.concat(validMldsaSig44);
        badPq[0] = bytes1(uint8(badPq[0]) ^ 0x01);
        assertEq(accPhaseA.validateHybridSignature(USER_OP_HASH, validEcdsaSig, badPq), 1, "Must reject corrupted PQ half");

        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(0xB0B, accPhaseA.computeHybridDigest(USER_OP_HASH));
        bytes memory badCl = abi.encodePacked(r2, s2, v2);
        assertEq(accPhaseA.validateHybridSignature(USER_OP_HASH, badCl, validMldsaSig44), 1, "Must reject wrong classical half");
    }

    function test_03_PhaseB_EIP8051_PreExpanded_20512B_Overhead() public view {
        uint256 g0 = gasleft();
        uint256 res = accPhaseB8051.validateHybridSignature(USER_OP_HASH, validEcdsaSig, validMldsaSig44);
        uint256 used = g0 - gasleft();
        console2.log("Phase B Hybrid AND (EIP-8051 4500 gas + 20,512B EXTCODECOPY) call gas:", used);
        assertEq(res, 0);
    }

    function test_04_PhaseB_EIP8355_Compressed_MLDSA44_65_87() public {
        uint256 g0 = gasleft();
        uint256 res44 = accPhaseB8355_44.validateHybridCalldataPk(USER_OP_HASH, validEcdsaSig, compressedPk44, validMldsaSig44);
        uint256 used44 = g0 - gasleft();
        console2.log("Phase B Hybrid AND (EIP-8355 0x12 ML-DSA-44 @ 6500 gas, Calldata PK) call gas:", used44);
        assertEq(res44, 0);

        bytes memory pk65 = new bytes(1952);
        bytes memory sig65 = new bytes(3309);
        bytes32 mPrime65 = keccak256(abi.encodePacked("ETH_HYB_MLDSA_V1", USER_OP_HASH, ecdsaAddr, keccak256(pk65)));
        (uint8 v65, bytes32 r65, bytes32 s65) = vm.sign(ECDSA_PRIVKEY, mPrime65);
        GasMeteredPrecompile pre65 = new GasMeteredPrecompile(9000);
        accPhaseB8355_65 = new HybridPQAccount(
            address(this), ecdsaAddr, pk65, address(0), address(pre65),
            HybridPQAccount.BackendMode.PHASE_B_EIP8355_COMPRESSED
        );
        uint256 g1 = gasleft();
        uint256 res65 = accPhaseB8355_65.validateHybridCalldataPk(USER_OP_HASH, abi.encodePacked(r65, s65, v65), pk65, sig65);
        uint256 used65 = g1 - gasleft();
        console2.log("Phase B Hybrid AND (EIP-8355 0x13 ML-DSA-65 @ 9000 gas, Calldata PK) call gas:", used65);
        assertEq(res65, 0);

        bytes memory pk87 = new bytes(2592);
        bytes memory sig87 = new bytes(4627);
        bytes32 mPrime87 = keccak256(abi.encodePacked("ETH_HYB_MLDSA_V1", USER_OP_HASH, ecdsaAddr, keccak256(pk87)));
        (uint8 v87, bytes32 r87, bytes32 s87) = vm.sign(ECDSA_PRIVKEY, mPrime87);
        GasMeteredPrecompile pre87 = new GasMeteredPrecompile(13500);
        accPhaseB8355_87 = new HybridPQAccount(
            address(this), ecdsaAddr, pk87, address(0), address(pre87),
            HybridPQAccount.BackendMode.PHASE_B_EIP8355_COMPRESSED
        );
        uint256 g2 = gasleft();
        uint256 res87 = accPhaseB8355_87.validateHybridCalldataPk(USER_OP_HASH, abi.encodePacked(r87, s87, v87), pk87, sig87);
        uint256 used87 = g2 - gasleft();
        console2.log("Phase B Hybrid AND (EIP-8355 0x14 ML-DSA-87 @ 13500 gas, Calldata PK) call gas:", used87);
        assertEq(res87, 0);
    }
}
