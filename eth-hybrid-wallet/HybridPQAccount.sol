// SPDX-License-Identifier: BSD-3-Clause
pragma solidity ^0.8.25;

interface IMLDSA44Verifier {
    function verify(address pkContract, bytes calldata m, bytes calldata sig) external view returns (bool);
}

contract HybridPQAccount {
    bytes constant DOMAIN_TAG = "ETH_HYB_MLDSA_V1";
    address public immutable entryPoint;
    address public ecdsaSigner;
    bytes32 public mldsaPubKeyHash;
    address public pkBlobContract;
    bytes   public compressedMldsaPk;

    enum BackendMode { PHASE_A_BYTECODE, PHASE_B_EIP8051_EXPANDED, PHASE_B_EIP8355_COMPRESSED }
    BackendMode public mode;
    address public verifierOrPrecompile;

    constructor(
        address _entryPoint,
        address _ecdsaSigner,
        bytes memory _compressedPk,
        address _pkBlobContract,
        address _verifierOrPrecompile,
        BackendMode _mode
    ) {
        entryPoint = _entryPoint;
        ecdsaSigner = _ecdsaSigner;
        compressedMldsaPk = _compressedPk;
        mldsaPubKeyHash = keccak256(_compressedPk);
        pkBlobContract = _pkBlobContract;
        verifierOrPrecompile = _verifierOrPrecompile;
        mode = _mode;
    }

    function computeHybridDigest(bytes32 userOpHash) public view returns (bytes32) {
        return keccak256(abi.encodePacked(DOMAIN_TAG, userOpHash, ecdsaSigner, mldsaPubKeyHash));
    }

    function validateClassicalOnly(bytes32 userOpHash, bytes calldata ecdsaSig) external view returns (uint256) {
        if (ecdsaSig.length != 65) return 1;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(ecdsaSig.offset)
            s := calldataload(add(ecdsaSig.offset, 32))
            v := byte(0, calldataload(add(ecdsaSig.offset, 64)))
        }
        address recovered = ecrecover(userOpHash, v, r, s);
        return (recovered != address(0) && recovered == ecdsaSigner) ? 0 : 1;
    }

    function validateHybridSignature(
        bytes32 userOpHash,
        bytes calldata ecdsaSig,
        bytes calldata mldsaSig
    ) external view returns (uint256 validationData) {
        if (ecdsaSig.length != 65) return 1;
        bytes32 mPrime = computeHybridDigest(userOpHash);

        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(ecdsaSig.offset)
            s := calldataload(add(ecdsaSig.offset, 32))
            v := byte(0, calldataload(add(ecdsaSig.offset, 64)))
        }
        address recovered = ecrecover(mPrime, v, r, s);
        if (recovered == address(0) || recovered != ecdsaSigner) return 1;

        bool pqOk = false;
        if (mode == BackendMode.PHASE_A_BYTECODE) {
            pqOk = IMLDSA44Verifier(verifierOrPrecompile).verify(pkBlobContract, abi.encodePacked(mPrime), mldsaSig);
        } else if (mode == BackendMode.PHASE_B_EIP8051_EXPANDED) {
            address blob = pkBlobContract;
            address precompile = verifierOrPrecompile;
            assembly {
                let ptr := mload(0x40)
                mstore(ptr, mPrime)
                calldatacopy(add(ptr, 32), mldsaSig.offset, 2420)
                extcodecopy(blob, add(ptr, 2452), 1, 20512)
                let ok := staticcall(gas(), precompile, ptr, 22964, ptr, 32)
                pqOk := and(ok, eq(mload(ptr), 1))
            }
        } else {
            bytes memory payload = abi.encodePacked(compressedMldsaPk, mldsaSig, mPrime);
            (bool ok, bytes memory ret) = verifierOrPrecompile.staticcall(payload);
            pqOk = (ok && ret.length >= 32 && abi.decode(ret, (uint256)) == 1);
        }

        return pqOk ? 0 : 1;
    }

    function validateHybridCalldataPk(
        bytes32 userOpHash,
        bytes calldata ecdsaSig,
        bytes calldata compressedPk,
        bytes calldata mldsaSig
    ) external view returns (uint256 validationData) {
        if (ecdsaSig.length != 65) return 1;
        if (keccak256(compressedPk) != mldsaPubKeyHash) return 1;
        bytes32 mPrime = computeHybridDigest(userOpHash);

        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(ecdsaSig.offset)
            s := calldataload(add(ecdsaSig.offset, 32))
            v := byte(0, calldataload(add(ecdsaSig.offset, 64)))
        }
        address recovered = ecrecover(mPrime, v, r, s);
        if (recovered == address(0) || recovered != ecdsaSigner) return 1;

        address precompile = verifierOrPrecompile;
        bool pqOk = false;
        assembly {
            let ptr := mload(0x40)
            let pkLen := compressedPk.length
            let sigLen := mldsaSig.length
            calldatacopy(ptr, compressedPk.offset, pkLen)
            calldatacopy(add(ptr, pkLen), mldsaSig.offset, sigLen)
            mstore(add(ptr, add(pkLen, sigLen)), mPrime)
            let totalLen := add(add(pkLen, sigLen), 32)
            let ok := staticcall(gas(), precompile, ptr, totalLen, ptr, 32)
            pqOk := and(ok, eq(mload(ptr), 1))
        }
        return pqOk ? 0 : 1;
    }
}
