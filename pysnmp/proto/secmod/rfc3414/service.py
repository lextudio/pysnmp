#
# This file is part of pysnmp software.
#
# Copyright (c) 2005-2020, Ilya Etingof <etingof@gmail.com>
#
# Copyright (c) 2024, LeXtudio Inc. <support@lextudio.com>
#
# License: https://www.pysnmp.com/pysnmp/license.html
#
import sys
import time
from typing import TYPE_CHECKING


from pyasn1.codec.ber import decoder, encoder, eoo
from pyasn1.error import PyAsn1Error
from pyasn1.type import constraint, namedtype, univ
from pysnmp import debug
from pysnmp.proto import api, errind, error, rfc1155, rfc3411
from pysnmp.proto.api import verdec
from pysnmp.proto.secmod.base import AbstractSecurityModel
from pysnmp.proto.secmod.eso.priv import aes192, aes256, des3
from pysnmp.proto.secmod.rfc3414.auth import hmacmd5, hmacsha, noauth
from pysnmp.proto.secmod.rfc3414.auth.base import AbstractAuthenticationService
from pysnmp.proto.secmod.rfc3414.priv import des, nopriv
from pysnmp.proto.secmod.rfc3414.priv.base import AbstractEncryptionService
from pysnmp.proto.secmod.rfc3826.priv import aes
from pysnmp.proto.secmod.rfc7860.auth import hmacsha2
from pysnmp.smi.error import NoSuchInstanceError
from pysnmp.smi.instrum import MibInstrumController

if TYPE_CHECKING:
    from pysnmp.entity.engine import SnmpEngine

# API to rfc1905 protocol objects
pMod = api.PROTOCOL_MODULES[api.SNMP_VERSION_2C]  # noqa: N816


# USM security params


class UsmSecurityParameters(rfc1155.TypeCoercionHackMixIn, univ.Sequence):
    """Create a User-based Security Model (USM) security parameters object."""

    componentType = namedtype.NamedTypes(  # noqa: N815
        namedtype.NamedType("msgAuthoritativeEngineId", univ.OctetString()),
        namedtype.NamedType(
            "msgAuthoritativeEngineBoots",
            univ.Integer().subtype(
                subtypeSpec=constraint.ValueRangeConstraint(0, 2147483647)
            ),
        ),
        namedtype.NamedType(
            "msgAuthoritativeEngineTime",
            univ.Integer().subtype(
                subtypeSpec=constraint.ValueRangeConstraint(0, 2147483647)
            ),
        ),
        namedtype.NamedType(
            "msgUserName",
            univ.OctetString().subtype(
                subtypeSpec=constraint.ValueSizeConstraint(0, 32)
            ),
        ),
        namedtype.NamedType("msgAuthenticationParameters", univ.OctetString()),
        namedtype.NamedType("msgPrivacyParameters", univ.OctetString()),
    )


class UserNotActiveError(Exception):
    """The user exists in the LCD, but has been taken out of service."""


class SnmpUSMSecurityModel(AbstractSecurityModel):
    """The User-based Security Model (USM) implements a security model based on a notion of a principal.

    A principal is a unique entity that can be authenticated
    and for which authorization information can be determined. The principal is
    identified by a securityName. The securityName is a text string that uniquely
    identifies the principal within the context of the securityDomain. The security
    domain is a collection of principals that share a common security policy. The
    security policy is a set of rules that govern the access to resources within the
    security domain. The security policy is enforced by the security services. The
    security services are the mechanisms that enforce the security policy. The
    security services are provided by the security model. The security model is a
    collection of security services that are provided by the SNMP engine. The USM
    provides the following security services: authentication, privacy, and access
    control. The USM is based on the use of the HMAC-MD5-96 and HMAC-SHA-96
    authentication protocols and the CBC-DES and CFB128-AES-128 privacy protocols.
    """

    SECURITY_MODEL_ID = 3
    AUTH_SERVICES: dict[tuple, AbstractAuthenticationService] = {
        hmacmd5.HmacMd5.SERVICE_ID: hmacmd5.HmacMd5(),
        hmacsha.HmacSha.SERVICE_ID: hmacsha.HmacSha(),
        hmacsha2.HmacSha2.SHA224_SERVICE_ID: hmacsha2.HmacSha2(
            hmacsha2.HmacSha2.SHA224_SERVICE_ID
        ),
        hmacsha2.HmacSha2.SHA256_SERVICE_ID: hmacsha2.HmacSha2(
            hmacsha2.HmacSha2.SHA256_SERVICE_ID
        ),
        hmacsha2.HmacSha2.SAH384_SERVICE_ID: hmacsha2.HmacSha2(
            hmacsha2.HmacSha2.SAH384_SERVICE_ID
        ),
        hmacsha2.HmacSha2.SHA512_SERVICE_ID: hmacsha2.HmacSha2(
            hmacsha2.HmacSha2.SHA512_SERVICE_ID
        ),
        noauth.NoAuth.SERVICE_ID: noauth.NoAuth(),
    }
    PRIV_SERVICES: dict[tuple, AbstractEncryptionService] = {
        des.Des.SERVICE_ID: des.Des(),
        des3.Des3.SERVICE_ID: des3.Des3(),
        aes.Aes.SERVICE_ID: aes.Aes(),
        aes192.AesBlumenthal192.SERVICE_ID: aes192.AesBlumenthal192(),
        aes256.AesBlumenthal256.SERVICE_ID: aes256.AesBlumenthal256(),
        aes192.Aes192.SERVICE_ID: aes192.Aes192(),  # non-standard
        aes256.Aes256.SERVICE_ID: aes256.Aes256(),  # non-standard
        nopriv.NoPriv.SERVICE_ID: nopriv.NoPriv(),
    }

    # If this, normally impossible, SNMP engine ID is present in LCD, we will use
    # its master/localized keys when preparing SNMP message towards any unknown peer
    # SNMP engine
    wildcard_security_engine_id = pMod.OctetString(hexValue="0000000000")

    def __init__(self):
        """Create a USM security model object."""
        AbstractSecurityModel.__init__(self)
        self.__securityParametersSpec = UsmSecurityParameters()
        self.__timeline = {}
        # engines whose timeline is only known from an unauthenticated Report
        self.__unverifiedEngines = set()
        self.__paramsBranchId = -1

    def _close(self):
        """
        Close the security model to test memory leak.

        This method is intended for unit testing purposes only.
        It closes the security model and checks if all associated resources are released.
        """
        if self._cache and not self._cache.is_empty():
            raise ValueError("Cache is not empty")

    def __sec2usr(self, snmpEngine: "SnmpEngine", securityName, securityEngineID=None):
        mibBuilder = snmpEngine.get_mib_builder()
        (usmUserEngineID,) = mibBuilder.import_symbols(  # type: ignore
            "SNMP-USER-BASED-SM-MIB", "usmUserEngineID"
        )
        if self.__paramsBranchId != usmUserEngineID.branchVersionId:
            usmUserName, usmUserSecurityName = mibBuilder.import_symbols(  # type: ignore
                "SNMP-USER-BASED-SM-MIB", "usmUserName", "usmUserSecurityName"
            )

            self.__securityToUserMap = {}

            nextMibNode = usmUserEngineID

            while True:
                try:
                    nextMibNode = usmUserEngineID.getNextNode(nextMibNode.name)

                except NoSuchInstanceError:
                    self.__paramsBranchId = usmUserEngineID.branchVersionId
                    debug.logger & debug.FLAG_SM and debug.logger(
                        "_sec2usr: built snmpEngineId + securityName to userName map, version {}: {!r}".format(
                            self.__paramsBranchId, self.__securityToUserMap
                        )
                    )
                    break

                instId = nextMibNode.name[len(usmUserSecurityName.name) :]

                __engineID = usmUserEngineID.getNode(
                    usmUserEngineID.name + instId
                ).syntax
                __userName = usmUserName.getNode(usmUserName.name + instId).syntax
                __securityName = usmUserSecurityName.getNode(
                    usmUserSecurityName.name + instId
                ).syntax

                k = __engineID, __securityName

                # first (lesser) securityName wins
                if k not in self.__securityToUserMap:
                    self.__securityToUserMap[k] = __userName

        if securityEngineID is None:
            (snmpEngineID,) = mibBuilder.import_symbols(  # type: ignore
                "__SNMP-FRAMEWORK-MIB", "snmpEngineID"
            )
            securityEngineID = snmpEngineID.syntax

        try:
            userName = self.__securityToUserMap[(securityEngineID, securityName)]
        except KeyError:
            debug.logger & debug.FLAG_SM and debug.logger(
                f"_sec2usr: no entry exists for snmpEngineId {securityEngineID!r}, securityName {securityName!r}"
            )
            raise NoSuchInstanceError()  # emulate MIB lookup

        debug.logger & debug.FLAG_SM and debug.logger(
            "_sec2usr: using userName {!r} for snmpEngineId {!r}, securityName {!r}".format(
                userName, securityEngineID, securityName
            )
        )

        return userName

    @staticmethod
    def __check_user_active(usmUserEntry, tblIdx):
        # Not the same as a missing user: no other row may replace this one
        usmUserStatus = usmUserEntry.getNode(usmUserEntry.name + (13,) + tblIdx).syntax
        if not usmUserStatus.hasValue() or usmUserStatus != 1:
            raise UserNotActiveError()

    @staticmethod
    def __get_user_info(
        mibInstrumController: MibInstrumController, securityEngineID, userName
    ):
        (usmUserEntry,) = mibInstrumController.get_mib_builder().import_symbols(  # type: ignore
            "SNMP-USER-BASED-SM-MIB", "usmUserEntry"
        )
        tblIdx = usmUserEntry.getInstIdFromIndices(securityEngineID, userName)
        SnmpUSMSecurityModel.__check_user_active(usmUserEntry, tblIdx)
        SnmpUSMSecurityModel.__check_derived_user(
            mibInstrumController, usmUserEntry, tblIdx
        )
        # Get userName & securityName
        usmUserName = usmUserEntry.getNode(usmUserEntry.name + (2,) + tblIdx).syntax
        usmUserSecurityName = usmUserEntry.getNode(
            usmUserEntry.name + (3,) + tblIdx
        ).syntax
        # Get protocols
        usmUserAuthProtocol = usmUserEntry.getNode(
            usmUserEntry.name + (5,) + tblIdx
        ).syntax
        usmUserPrivProtocol = usmUserEntry.getNode(
            usmUserEntry.name + (8,) + tblIdx
        ).syntax
        # Get keys
        (pysnmpUsmKeyEntry,) = mibInstrumController.get_mib_builder().import_symbols(  # type: ignore
            "PYSNMP-USM-MIB", "pysnmpUsmKeyEntry"
        )
        pysnmpUsmKeyAuthLocalized = pysnmpUsmKeyEntry.getNode(
            pysnmpUsmKeyEntry.name + (1,) + tblIdx
        ).syntax
        pysnmpUsmKeyPrivLocalized = pysnmpUsmKeyEntry.getNode(
            pysnmpUsmKeyEntry.name + (2,) + tblIdx
        ).syntax
        return (
            usmUserName,
            usmUserSecurityName,
            usmUserAuthProtocol,
            pysnmpUsmKeyAuthLocalized,
            usmUserPrivProtocol,
            pysnmpUsmKeyPrivLocalized,
        )

    @staticmethod
    def __clear_auth_priv_flags(msg):
        """Clear the auth/priv flags, keeping the reportableFlag (RFC 3412 §6.4)."""
        headerData = msg.getComponentByPosition(1)
        (msgFlags,) = headerData.getComponentByPosition(2).asNumbers()
        headerData.setComponentByPosition(
            2,
            univ.OctetString((msgFlags & 0x04,)),
            verifyConstraints=False,
            matchTags=False,
            matchConstraints=False,
        )

    @staticmethod
    def __is_receiver_authoritative(msg, scopedPduData):
        """Tell whether this engine is authoritative for the message.

        The receiver of a Confirmed Class PDU is authoritative (RFC 3414
        §1.5.1). If the PDU is encrypted, the reportableFlag tells (RFC 3412
        §6.4).
        """
        if scopedPduData.getName() == "plaintext":
            pdus = scopedPduData.getComponent().getComponentByPosition(2)
            return pdus.getComponent().tagSet in rfc3411.CONFIRMED_CLASS_PDUS
        (msgFlags,) = (
            msg.getComponentByPosition(1).getComponentByPosition(2).asNumbers()
        )
        return bool(msgFlags & 0x04)

    @staticmethod
    def __localize_user_keys(usmUserEntry, pysnmpUsmKeyEntry, tblIdx, securityEngineID):
        """Return the protocols of a user and its keys for another SNMP engine.

        Raises NoSuchInstanceError or UserNotActiveError if there is no such
        user at the moment, or no master key to compute the keys from.
        """
        cls = SnmpUSMSecurityModel
        cls.__check_user_active(usmUserEntry, tblIdx)
        usmUserAuthProtocol = usmUserEntry.getNode(
            usmUserEntry.name + (5,) + tblIdx
        ).syntax
        usmUserPrivProtocol = usmUserEntry.getNode(
            usmUserEntry.name + (8,) + tblIdx
        ).syntax
        pysnmpUsmKeyAuth = pysnmpUsmKeyEntry.getNode(
            pysnmpUsmKeyEntry.name + (3,) + tblIdx
        )
        pysnmpUsmKeyPriv = pysnmpUsmKeyEntry.getNode(
            pysnmpUsmKeyEntry.name + (4,) + tblIdx
        )

        if usmUserAuthProtocol not in cls.AUTH_SERVICES:
            raise error.StatusInformation(
                errorIndication=errind.unsupportedAuthProtocol
            )
        if usmUserPrivProtocol not in cls.PRIV_SERVICES:
            raise error.StatusInformation(
                errorIndication=errind.unsupportedPrivProtocol
            )
        for protocol, noProtocol, masterKey in (
            (usmUserAuthProtocol, noauth.NoAuth, pysnmpUsmKeyAuth),
            (usmUserPrivProtocol, nopriv.NoPriv, pysnmpUsmKeyPriv),
        ):
            # A user may only have localized keys. The default value of the
            # columns is all zeros, which would give a key anybody can compute.
            if protocol != noProtocol.SERVICE_ID and not any(
                masterKey.syntax.asNumbers()
            ):
                debug.logger & debug.FLAG_SM and debug.logger(
                    f"__localizeUserKeys: no master key at {masterKey.name}"
                )
                raise NoSuchInstanceError(name=masterKey.name)

        localAuthKey = cls.AUTH_SERVICES[usmUserAuthProtocol].localize_key(
            pysnmpUsmKeyAuth.syntax, securityEngineID
        )
        localPrivKey = cls.PRIV_SERVICES[usmUserPrivProtocol].localize_key(
            usmUserAuthProtocol, pysnmpUsmKeyPriv.syntax, securityEngineID
        )
        return usmUserAuthProtocol, localAuthKey, usmUserPrivProtocol, localPrivKey

    @staticmethod
    def __get_user_origin(usmUserEntry, pysnmpUsmKeyEntry, tblIdx):
        """Return what the rows for other SNMP engines are made from."""
        SnmpUSMSecurityModel.__check_user_active(usmUserEntry, tblIdx)
        return tuple(
            table.getNode(table.name + (column,) + tblIdx).syntax
            for table, column in (
                (usmUserEntry, 5),
                (usmUserEntry, 8),
                (pysnmpUsmKeyEntry, 3),
                (pysnmpUsmKeyEntry, 4),
            )
        )

    @staticmethod
    def __check_derived_user(mibInstrumController, usmUserEntry, tblIdx):
        """Drop a row made for another SNMP engine that is out of date.

        Such a row is a copy of a user of this engine, with the keys for the
        other one. The user may have been disabled, deleted, or given other
        protocols or keys since, over SNMP or otherwise. What has been changed
        in the row itself, such as its keys by a key change, does not matter.

        Raises NoSuchInstanceError if the row has been dropped.
        """
        cls = SnmpUSMSecurityModel
        usmUserCloneFrom = usmUserEntry.getNode(usmUserEntry.name + (4,) + tblIdx)
        if not usmUserCloneFrom.syntax.hasValue():
            return
        # Not zeroDotZero, nor the usmUserCloneFrom of a user created over SNMP
        baseIdx = tuple(usmUserCloneFrom.syntax)
        if len(baseIdx) < 3 or baseIdx[: len(usmUserEntry.name)] == usmUserEntry.name:
            return

        (pysnmpUsmKeyEntry,) = mibInstrumController.get_mib_builder().import_symbols(  # type: ignore
            "PYSNMP-USM-MIB", "pysnmpUsmKeyEntry"
        )
        try:
            origin = cls.__get_user_origin(usmUserEntry, pysnmpUsmKeyEntry, baseIdx)
            # A row that was not made here only needs its user
            if getattr(usmUserCloneFrom, "userOrigin", origin) == origin:
                return
        except (NoSuchInstanceError, UserNotActiveError):
            pass

        debug.logger & debug.FLAG_SM and debug.logger(
            f"__checkDerivedUser: dropping the outdated row {tblIdx}"
        )
        mibInstrumController.write_variables((
            usmUserEntry.name + (13,) + tblIdx,
            "destroy",
        ))
        raise NoSuchInstanceError(name=usmUserEntry.name + (13,) + tblIdx)

    def __clone_user_info(self, snmpEngine: "SnmpEngine", securityEngineID, userName):
        (snmpEngineID,) = snmpEngine.get_mib_builder().import_symbols(  # type: ignore
            "__SNMP-FRAMEWORK-MIB", "snmpEngineID"
        )
        # Proto entry
        (usmUserEntry,) = snmpEngine.get_mib_builder().import_symbols(  # type: ignore
            "SNMP-USER-BASED-SM-MIB", "usmUserEntry"
        )
        tblIdx1 = usmUserEntry.getInstIdFromIndices(snmpEngineID.syntax, userName)
        self.__check_user_active(usmUserEntry, tblIdx1)
        usmUserName = usmUserEntry.getNode(usmUserEntry.name + (2,) + tblIdx1)
        usmUserSecurityName = usmUserEntry.getNode(usmUserEntry.name + (3,) + tblIdx1)
        usmUserCloneFrom = usmUserEntry.getNode(usmUserEntry.name + (4,) + tblIdx1)
        (pysnmpUsmKeyEntry,) = snmpEngine.get_mib_builder().import_symbols(  # type: ignore
            "PYSNMP-USM-MIB", "pysnmpUsmKeyEntry"
        )

        userOrigin = self.__get_user_origin(usmUserEntry, pysnmpUsmKeyEntry, tblIdx1)

        # Localize the keys first: there must be no row without them
        (
            usmUserAuthProtocol,
            localAuthKey,
            usmUserPrivProtocol,
            localPrivKey,
        ) = self.__localize_user_keys(
            usmUserEntry, pysnmpUsmKeyEntry, tblIdx1, securityEngineID
        )

        # Create new row from proto values

        tblIdx2 = usmUserEntry.getInstIdFromIndices(securityEngineID, userName)

        # New row
        snmpEngine.message_dispatcher.mib_instrum_controller.write_variables(
            (usmUserEntry.name + (13,) + tblIdx2, 4), **dict(snmpEngine=snmpEngine)
        )

        # Set user&securityNames
        usmUserEntry.getNode(
            usmUserEntry.name + (2,) + tblIdx2
        ).syntax = usmUserName.syntax
        usmUserEntry.getNode(
            usmUserEntry.name + (3,) + tblIdx2
        ).syntax = usmUserSecurityName.syntax

        # Store a reference to original row, and what it was like
        derivedCloneFrom = usmUserEntry.getNode(usmUserEntry.name + (4,) + tblIdx2)
        derivedCloneFrom.syntax = usmUserCloneFrom.syntax.clone(tblIdx1)
        derivedCloneFrom.userOrigin = userOrigin

        # Set protocols
        usmUserEntry.getNode(
            usmUserEntry.name + (5,) + tblIdx2
        ).syntax = usmUserAuthProtocol
        usmUserEntry.getNode(
            usmUserEntry.name + (8,) + tblIdx2
        ).syntax = usmUserPrivProtocol

        # Set keys
        pysnmpUsmKeyAuthLocalized = pysnmpUsmKeyEntry.getNode(
            pysnmpUsmKeyEntry.name + (1,) + tblIdx2
        )
        if localAuthKey is not None:
            pysnmpUsmKeyAuthLocalized.syntax = pysnmpUsmKeyAuthLocalized.syntax.clone(
                localAuthKey
            )
        pysnmpUsmKeyPrivLocalized = pysnmpUsmKeyEntry.getNode(
            pysnmpUsmKeyEntry.name + (2,) + tblIdx2
        )
        if localPrivKey is not None:
            pysnmpUsmKeyPrivLocalized.syntax = pysnmpUsmKeyPrivLocalized.syntax.clone(
                localPrivKey
            )
        return (
            usmUserName.syntax,
            usmUserSecurityName.syntax,
            usmUserAuthProtocol,
            pysnmpUsmKeyAuthLocalized.syntax,
            usmUserPrivProtocol,
            pysnmpUsmKeyPrivLocalized.syntax,
        )

    def __generate_request_or_response_message(
        self,
        snmpEngine: "SnmpEngine",
        messageProcessingModel,
        globalData,
        maxMessageSize,
        securityModel,
        securityEngineID,
        securityName,
        securityLevel,
        scopedPDU,
        securityStateReference,
        ctx,
    ):
        mibBuilder = snmpEngine.get_mib_builder()
        snmpEngineID = mibBuilder.import_symbols(
            "__SNMP-FRAMEWORK-MIB", "snmpEngineID"
        )[0].syntax  # type: ignore
        msg = globalData

        # 3.1.1
        if securityStateReference is not None:
            # 3.1.1a
            cachedSecurityData = self._cache.pop(securityStateReference)
            usmUserName = cachedSecurityData["msgUserName"]
            if "usmUserSecurityName" in cachedSecurityData:
                usmUserSecurityName = cachedSecurityData["usmUserSecurityName"]
            else:
                usmUserSecurityName = usmUserName
            if "usmUserAuthProtocol" in cachedSecurityData:
                usmUserAuthProtocol = cachedSecurityData["usmUserAuthProtocol"]
            else:
                usmUserAuthProtocol = noauth.NoAuth.SERVICE_ID
            if "usmUserAuthKeyLocalized" in cachedSecurityData:
                usmUserAuthKeyLocalized = cachedSecurityData["usmUserAuthKeyLocalized"]
            else:
                usmUserAuthKeyLocalized = None
            if "usmUserPrivProtocol" in cachedSecurityData:
                usmUserPrivProtocol = cachedSecurityData["usmUserPrivProtocol"]
            else:
                usmUserPrivProtocol = nopriv.NoPriv.SERVICE_ID
            if "usmUserPrivKeyLocalized" in cachedSecurityData:
                usmUserPrivKeyLocalized = cachedSecurityData["usmUserPrivKeyLocalized"]
            else:
                usmUserPrivKeyLocalized = None

            securityEngineID = snmpEngineID

            debug.logger & debug.FLAG_SM and debug.logger(
                "__generateRequestOrResponseMsg: using cached USM user entry "
                'usmUserName "%s" '
                'usmUserSecurityName "%s" '
                'usmUserAuthProtocol "%s" '
                'usmUserAuthKeyLocalized "%s" '
                'usmUserPrivProtocol "%s" '
                'usmUserPrivKeyLocalized "%s" for '
                'securityEngineID "%s" and  securityName "%s" found by '
                'securityStateReference "%s" '
                % (
                    usmUserName,
                    usmUserSecurityName,
                    usmUserAuthProtocol,
                    usmUserAuthKeyLocalized and usmUserAuthKeyLocalized.prettyPrint(),
                    usmUserPrivProtocol,
                    usmUserPrivKeyLocalized and usmUserPrivKeyLocalized.prettyPrint(),
                    securityEngineID.prettyPrint(),
                    securityName,
                    securityStateReference,
                )
            )

        elif securityEngineID:
            # 3.1.1b
            try:
                try:
                    (
                        usmUserName,
                        usmUserSecurityName,
                        usmUserAuthProtocol,
                        usmUserAuthKeyLocalized,
                        usmUserPrivProtocol,
                        usmUserPrivKeyLocalized,
                    ) = self.__get_user_info(
                        snmpEngine.message_dispatcher.mib_instrum_controller,
                        securityEngineID,
                        self.__sec2usr(snmpEngine, securityName, securityEngineID),
                    )

                except NoSuchInstanceError:
                    (
                        usmUserName,
                        usmUserSecurityName,
                        usmUserAuthProtocol,
                        usmUserAuthKeyLocalized,
                        usmUserPrivProtocol,
                        usmUserPrivKeyLocalized,
                    ) = self.__get_user_info(
                        snmpEngine.message_dispatcher.mib_instrum_controller,
                        self.wildcard_security_engine_id,
                        self.__sec2usr(
                            snmpEngine, securityName, self.wildcard_security_engine_id
                        ),
                    )

                debug.logger & debug.FLAG_SM and debug.logger(
                    "__generateRequestOrResponseMsg: found USM user entry "
                    'usmUserName "%s" '
                    'usmUserSecurityName "%s" '
                    'usmUserAuthProtocol "%s" '
                    'usmUserAuthKeyLocalized "%s" '
                    'usmUserPrivProtocol "%s" '
                    'usmUserPrivKeyLocalized "%s" by '
                    'securityEngineID "%s" and  securityName "%s"'
                    % (
                        usmUserName,
                        usmUserSecurityName,
                        usmUserAuthProtocol,
                        usmUserAuthKeyLocalized
                        and usmUserAuthKeyLocalized.prettyPrint(),
                        usmUserPrivProtocol,
                        usmUserPrivKeyLocalized
                        and usmUserPrivKeyLocalized.prettyPrint(),
                        securityEngineID.prettyPrint(),
                        securityName,
                    )
                )

            except NoSuchInstanceError:
                (pysnmpUsmDiscovery,) = mibBuilder.import_symbols(  # type: ignore
                    "__PYSNMP-USM-MIB", "pysnmpUsmDiscovery"
                )
                reportUnknownName = not pysnmpUsmDiscovery.syntax
                if not reportUnknownName:
                    try:
                        (
                            usmUserName,
                            usmUserSecurityName,
                            usmUserAuthProtocol,
                            usmUserAuthKeyLocalized,
                            usmUserPrivProtocol,
                            usmUserPrivKeyLocalized,
                        ) = self.__clone_user_info(
                            snmpEngine,
                            securityEngineID,
                            self.__sec2usr(snmpEngine, securityName),
                        )  # type: ignore

                        debug.logger & debug.FLAG_SM and debug.logger(
                            "__generateRequestOrResponseMsg: cloned USM user entry "
                            'usmUserName "%s" '
                            'usmUserSecurityName "%s" '
                            'usmUserAuthProtocol "%s" '
                            'usmUserAuthKeyLocalized "%s" '
                            'usmUserPrivProtocol "%s" '
                            'usmUserPrivKeyLocalized "%s" for '
                            'securityEngineID "%s" and  securityName "%s"'
                            % (
                                usmUserName,
                                usmUserSecurityName,
                                usmUserAuthProtocol,
                                usmUserAuthKeyLocalized
                                and usmUserAuthKeyLocalized.prettyPrint(),
                                usmUserPrivProtocol,
                                usmUserPrivKeyLocalized
                                and usmUserPrivKeyLocalized.prettyPrint(),
                                securityEngineID.prettyPrint(),
                                securityName,
                            )
                        )

                    except (NoSuchInstanceError, UserNotActiveError):
                        debug.logger & debug.FLAG_SM and debug.logger(
                            "__generateRequestOrResponseMsg: failed to clone "
                            'USM user for securityEngineID "%s" securityName '
                            '"%s"' % (securityEngineID, securityName)
                        )

                        reportUnknownName = True

                if reportUnknownName:
                    raise error.StatusInformation(
                        errorIndication=errind.unknownSecurityName
                    )

            except UserNotActiveError:
                debug.logger & debug.FLAG_SM and debug.logger(
                    f"__generateRequestOrResponseMsg: user of {securityName!r} is not active"
                )
                raise error.StatusInformation(
                    errorIndication=errind.unknownSecurityName
                )

            except PyAsn1Error:
                debug.logger & debug.FLAG_SM and debug.logger(
                    f"__generateRequestOrResponseMsg: {sys.exc_info()[1]}"
                )
                (snmpInGenErrs,) = mibBuilder.import_symbols(  # type: ignore
                    "__SNMPv2-MIB", "snmpInGenErrs"
                )
                snmpInGenErrs.syntax += 1
                raise error.StatusInformation(errorIndication=errind.invalidMsg)

        else:
            # 4. (start SNMP engine ID discovery)
            securityEngineID = securityName = b""
            securityLevel = 1

            scopedPDU.setComponentByPosition(
                0,
                b"",
                verifyConstraints=False,
                matchTags=False,
                matchConstraints=False,
            )

            self.__clear_auth_priv_flags(msg)

            emptyPdu = scopedPDU.getComponentByPosition(2).getComponent()

            # we edit the rest of the structures in-place because they
            # are ours for as long as this stack lasts, however PDU
            # is more persistent and should not be touched

            emptyPdu = emptyPdu.clone()
            pMod.apiPDU.set_defaults(emptyPdu)

            scopedPDU.getComponentByPosition(2).setComponentByType(
                emptyPdu.tagSet,
                emptyPdu,
                verifyConstraints=False,
                matchTags=False,
                matchConstraints=False,
            )

            usmUserName = usmUserSecurityName = b""
            usmUserAuthProtocol = noauth.NoAuth.SERVICE_ID
            usmUserPrivProtocol = nopriv.NoPriv.SERVICE_ID
            usmUserAuthKeyLocalized = usmUserPrivKeyLocalized = None

            debug.logger & debug.FLAG_SM and debug.logger(
                "__generateRequestOrResponseMsg: using blank USM info for peer "
                "SNMP engine ID discovery "
                'usmUserName "%s" '
                'usmUserSecurityName "%s" '
                'usmUserAuthProtocol "%s" '
                'usmUserAuthKeyLocalized "%s" '
                'usmUserPrivProtocol "%s" '
                'usmUserPrivKeyLocalized "%s" for '
                'securityEngineID "%s" and  securityName "%s"'
                % (
                    usmUserName,
                    usmUserSecurityName,
                    usmUserAuthProtocol,
                    usmUserAuthKeyLocalized,
                    usmUserPrivProtocol,
                    usmUserPrivKeyLocalized,
                    securityEngineID and securityEngineID.prettyPrint(),
                    securityName,
                )
            )

        # 3.1.2
        if ctx:
            if (
                ctx == errind.authenticationFailure
                or ctx == errind.unknownSecurityName
                or ctx == errind.decryptionError
            ):
                debug.logger & debug.FLAG_SM and debug.logger(
                    "__generateRequestOrResponseMsg: ctx is known error indication %s"
                    % ctx
                )
                securityLevel = 1
                self.__clear_auth_priv_flags(msg)

        if securityLevel == 3:
            if (
                usmUserAuthProtocol == noauth.NoAuth.SERVICE_ID
                or usmUserPrivProtocol == nopriv.NoPriv.SERVICE_ID
            ):
                raise error.StatusInformation(
                    errorIndication=errind.unsupportedSecurityLevel
                )

        # 3.1.3
        if securityLevel == 3 or securityLevel == 2:
            if usmUserAuthProtocol == noauth.NoAuth.SERVICE_ID:
                raise error.StatusInformation(
                    errorIndication=errind.unsupportedSecurityLevel
                )

        securityParameters = self.__securityParametersSpec

        scopedPDUData = msg.setComponentByPosition(3).getComponentByPosition(3)
        scopedPDUData.setComponentByPosition(
            0,
            scopedPDU,
            verifyConstraints=False,
            matchTags=False,
            matchConstraints=False,
        )

        # 3.1.6a
        snmpEngineBoots = snmpEngineTime = 0

        if securityLevel in (1, 2, 3):
            pdu = scopedPDU.getComponentByPosition(2).getComponent()

            # 3.1.6.b
            if pdu.tagSet in rfc3411.UNCONFIRMED_CLASS_PDUS:
                (snmpEngineBoots, snmpEngineTime) = mibBuilder.import_symbols(  # type: ignore
                    "__SNMP-FRAMEWORK-MIB", "snmpEngineBoots", "snmpEngineTime"
                )

                snmpEngineBoots = snmpEngineBoots.syntax
                snmpEngineTime = snmpEngineTime.syntax.clone()

                debug.logger & debug.FLAG_SM and debug.logger(
                    "__generateRequestOrResponseMsg: read snmpEngineBoots, snmpEngineTime from LCD"
                )

            # 3.1.6a
            elif securityEngineID in self.__timeline:
                (
                    snmpEngineBoots,
                    snmpEngineTime,
                    latestReceivedEngineTime,
                    latestUpdateTimestamp,
                ) = self.__timeline[securityEngineID]

                debug.logger & debug.FLAG_SM and debug.logger(
                    "__generateRequestOrResponseMsg: read snmpEngineBoots, snmpEngineTime from timeline"
                )

            # 3.1.6.c
            else:
                debug.logger & debug.FLAG_SM and debug.logger(
                    "__generateRequestOrResponseMsg: assuming zero snmpEngineBoots, snmpEngineTime"
                )

            debug.logger & debug.FLAG_SM and debug.logger(
                "__generateRequestOrResponseMsg: use snmpEngineBoots {} snmpEngineTime {} for securityEngineID {!r}".format(
                    snmpEngineBoots, snmpEngineTime, securityEngineID
                )
            )

        # 3.1.4a
        if securityLevel == 3:
            if usmUserPrivProtocol in self.PRIV_SERVICES:
                privHandler = self.PRIV_SERVICES[usmUserPrivProtocol]
            else:
                raise error.StatusInformation(errorIndication=errind.encryptionError)

            debug.logger & debug.FLAG_SM and debug.logger(
                "__generateRequestOrResponseMsg: scopedPDU %s" % scopedPDU.prettyPrint()
            )

            try:
                dataToEncrypt = encoder.encode(scopedPDU)

            except PyAsn1Error:
                debug.logger & debug.FLAG_SM and debug.logger(
                    "__generateRequestOrResponseMsg: scopedPDU serialization error: %s"
                    % sys.exc_info()[1]
                )
                raise error.StatusInformation(errorIndication=errind.serializationError)

            debug.logger & debug.FLAG_SM and debug.logger(
                "__generateRequestOrResponseMsg: scopedPDU encoded into %s"
                % debug.hexdump(dataToEncrypt)
            )

            # noinspection PyUnboundLocalVariable
            (encryptedData, privParameters) = privHandler.encrypt_data(
                usmUserPrivKeyLocalized,
                (snmpEngineBoots, snmpEngineTime, None),
                dataToEncrypt,
            )  # type: ignore

            securityParameters.setComponentByPosition(
                5,
                privParameters,
                verifyConstraints=False,
                matchTags=False,
                matchConstraints=False,
            )
            scopedPDUData.setComponentByPosition(
                1,
                encryptedData,
                verifyConstraints=False,
                matchTags=False,
                matchConstraints=False,
            )

            debug.logger & debug.FLAG_SM and debug.logger(
                "__generateRequestOrResponseMsg: scopedPDU ciphered into %s"
                % debug.hexdump(encryptedData)
            )

        # 3.1.4b
        elif securityLevel == 1 or securityLevel == 2:
            securityParameters.setComponentByPosition(5, "")

        debug.logger & debug.FLAG_SM and debug.logger(
            "__generateRequestOrResponseMsg: %s" % scopedPDUData.prettyPrint()
        )

        # 3.1.5
        securityParameters.setComponentByPosition(
            0,
            securityEngineID,
            verifyConstraints=False,
            matchTags=False,
            matchConstraints=False,
        )
        securityParameters.setComponentByPosition(
            1,
            snmpEngineBoots,
            verifyConstraints=False,
            matchTags=False,
            matchConstraints=False,
        )
        securityParameters.setComponentByPosition(
            2,
            snmpEngineTime,
            verifyConstraints=False,
            matchTags=False,
            matchConstraints=False,
        )

        # 3.1.7
        securityParameters.setComponentByPosition(
            3,
            usmUserName,
            verifyConstraints=False,
            matchTags=False,
            matchConstraints=False,
        )

        # 3.1.8a
        if securityLevel == 3 or securityLevel == 2:
            if usmUserAuthProtocol in self.AUTH_SERVICES:
                authHandler = self.AUTH_SERVICES[usmUserAuthProtocol]
            else:
                raise error.StatusInformation(
                    errorIndication=errind.authenticationFailure
                )

            # extra-wild hack to facilitate BER substrate in-place re-write
            securityParameters.setComponentByPosition(
                4, "\x00" * authHandler.digest_length
            )

            debug.logger & debug.FLAG_SM and debug.logger(
                f"__generateRequestOrResponseMsg: {securityParameters.prettyPrint()}"
            )

            try:
                msg.setComponentByPosition(
                    2, encoder.encode(securityParameters), verifyConstraints=False
                )

            except PyAsn1Error:
                debug.logger & debug.FLAG_SM and debug.logger(
                    "__generateRequestOrResponseMsg: securityParameters serialization error: %s"
                    % sys.exc_info()[1]
                )
                raise error.StatusInformation(errorIndication=errind.serializationError)

            debug.logger & debug.FLAG_SM and debug.logger(
                "__generateRequestOrResponseMsg: auth outgoing msg: %s"
                % msg.prettyPrint()
            )

            try:
                wholeMsg = encoder.encode(msg)

            except PyAsn1Error:
                debug.logger & debug.FLAG_SM and debug.logger(
                    "__generateRequestOrResponseMsg: msg serialization error: %s"
                    % sys.exc_info()[1]
                )
                raise error.StatusInformation(errorIndication=errind.serializationError)

            # noinspection PyUnboundLocalVariable
            authenticatedWholeMsg = authHandler.authenticate_outgoing_message(
                usmUserAuthKeyLocalized, wholeMsg
            )

        # 3.1.8b
        else:
            securityParameters.setComponentByPosition(
                4, "", verifyConstraints=False, matchTags=False, matchConstraints=False
            )

            debug.logger & debug.FLAG_SM and debug.logger(
                f"__generateRequestOrResponseMsg: {securityParameters.prettyPrint()}"
            )

            try:
                msg.setComponentByPosition(
                    2,
                    encoder.encode(securityParameters),
                    verifyConstraints=False,
                    matchTags=False,
                    matchConstraints=False,
                )

            except PyAsn1Error:
                debug.logger & debug.FLAG_SM and debug.logger(
                    "__generateRequestOrResponseMsg: secutiryParameters serialization error: %s"
                    % sys.exc_info()[1]
                )
                raise error.StatusInformation(errorIndication=errind.serializationError)

            try:
                debug.logger & debug.FLAG_SM and debug.logger(
                    "__generateRequestOrResponseMsg: plain outgoing msg: %s"
                    % msg.prettyPrint()
                )
                authenticatedWholeMsg = encoder.encode(msg)

            except PyAsn1Error:
                debug.logger & debug.FLAG_SM and debug.logger(
                    "__generateRequestOrResponseMsg: msg serialization error: %s"
                    % sys.exc_info()[1]
                )
                raise error.StatusInformation(errorIndication=errind.serializationError)

        debug.logger & debug.FLAG_SM and debug.logger(
            "__generateRequestOrResponseMsg: {} outgoing msg: {}".format(
                securityLevel > 1 and "authenticated" or "plain",
                debug.hexdump(authenticatedWholeMsg),
            )
        )

        # 3.1.9
        return msg.getComponentByPosition(2), authenticatedWholeMsg

    def generate_request_message(
        self,
        snmpEngine: "SnmpEngine",
        messageProcessingModel,
        globalData,
        maxMessageSize,
        securityModel,
        securityEngineID,
        securityName,
        securityLevel,
        scopedPDU,
    ):
        """Generate SNMP request message."""
        return self.__generate_request_or_response_message(
            snmpEngine,
            messageProcessingModel,
            globalData,
            maxMessageSize,
            securityModel,
            securityEngineID,
            securityName,
            securityLevel,
            scopedPDU,
            None,
            None,
        )

    def generate_response_message(
        self,
        snmpEngine: "SnmpEngine",
        messageProcessingModel,
        globalData,
        maxMessageSize,
        securityModel,
        securityEngineID,
        securityName,
        securityLevel,
        scopedPDU,
        securityStateReference,
        ctx,
    ):
        """Generate SNMP response message."""
        return self.__generate_request_or_response_message(
            snmpEngine,
            messageProcessingModel,
            globalData,
            maxMessageSize,
            securityModel,
            securityEngineID,
            securityName,
            securityLevel,
            scopedPDU,
            securityStateReference,
            ctx,
        )

    # 3.2
    def process_incoming_message(
        self,
        snmpEngine: "SnmpEngine",
        messageProcessingModel,
        maxMessageSize,
        securityParameters,
        securityModel,
        securityLevel,
        wholeMsg,
        msg,
    ):
        """Process incoming SNMP message."""
        mibBuilder = snmpEngine.get_mib_builder()

        # 3.2.9 -- moved up here to be able to report
        # maxSizeResponseScopedPDU on error
        # (48 - maximum SNMPv3 header length)
        maxSizeResponseScopedPDU = int(maxMessageSize) - len(securityParameters) - 48

        debug.logger & debug.FLAG_SM and debug.logger(
            "processIncomingMsg: securityParameters %s"
            % debug.hexdump(securityParameters)
        )

        # 3.2.1
        securityParameters, rest = verdec.decode_message(
            securityParameters, asn1Spec=self.__securityParametersSpec
        )

        debug.logger & debug.FLAG_SM and debug.logger(
            f"processIncomingMsg: {securityParameters.prettyPrint()}"
        )

        if eoo.endOfOctets.isSameTypeWith(securityParameters):
            raise error.StatusInformation(errorIndication=errind.parseError)

        # 3.2.2
        msgAuthoritativeEngineId = securityParameters.getComponentByPosition(0)
        securityStateReference = self._cache.push(
            msgUserName=securityParameters.getComponentByPosition(3)
        )

        debug.logger & debug.FLAG_SM and debug.logger(
            "processIncomingMsg: cache write securityStateReference {} by msgUserName {}".format(
                securityStateReference, securityParameters.getComponentByPosition(3)
            )
        )

        scopedPduData = msg.getComponentByPosition(3)

        # Used for error reporting
        contextEngineId = mibBuilder.import_symbols(
            "__SNMP-FRAMEWORK-MIB", "snmpEngineID"
        )[0].syntax  # type: ignore
        contextName = b""

        snmpEngineID = mibBuilder.import_symbols(
            "__SNMP-FRAMEWORK-MIB", "snmpEngineID"
        )[0].syntax  # type: ignore

        # 3.2.3
        if (
            msgAuthoritativeEngineId != snmpEngineID
            and msgAuthoritativeEngineId not in self.__timeline
        ):
            if (
                msgAuthoritativeEngineId
                and 4 < len(msgAuthoritativeEngineId) < 33
                and not self.__is_receiver_authoritative(msg, scopedPduData)
            ):
                # 3.2.3a - cloned user when request was sent
                debug.logger & debug.FLAG_SM and debug.logger(
                    f"processIncomingMsg: non-synchronized securityEngineID {msgAuthoritativeEngineId!r}"
                )
            else:
                # 3.2.3b
                debug.logger & debug.FLAG_SM and debug.logger(
                    "processIncomingMsg: peer requested snmpEngineID discovery"
                )
                (usmStatsUnknownEngineIDs,) = mibBuilder.import_symbols(  # type: ignore
                    "__SNMP-USER-BASED-SM-MIB", "usmStatsUnknownEngineIDs"
                )
                usmStatsUnknownEngineIDs.syntax += 1
                debug.logger & debug.FLAG_SM and debug.logger(
                    "processIncomingMsg: null or malformed msgAuthoritativeEngineId"
                )
                (pysnmpUsmDiscoverable,) = mibBuilder.import_symbols(  # type: ignore
                    "__PYSNMP-USM-MIB", "pysnmpUsmDiscoverable"
                )
                if pysnmpUsmDiscoverable.syntax:
                    debug.logger & debug.FLAG_SM and debug.logger(
                        "processIncomingMsg: starting snmpEngineID discovery procedure"
                    )

                    # Report original contextName
                    if scopedPduData.getName() != "plaintext":
                        # request-id 0 (RFC 3412 §7.1.3c)
                        debug.logger & debug.FLAG_SM and debug.logger(
                            "processIncomingMsg: scopedPduData not plaintext %s"
                            % scopedPduData.prettyPrint()
                        )
                        # The Report generation releases securityStateReference
                        raise error.StatusInformation(
                            errorIndication=errind.unknownEngineID,
                            oid=usmStatsUnknownEngineIDs.name,
                            val=usmStatsUnknownEngineIDs.syntax,
                            securityStateReference=securityStateReference,
                            securityLevel=1,  # no keys for a foreign engine ID
                            contextEngineId=contextEngineId,
                            contextName=contextName,
                            maxSizeResponseScopedPDU=maxSizeResponseScopedPDU,
                        )

                    # 7.2.6.a.1
                    scopedPdu = scopedPduData.getComponent()
                    contextEngineId = scopedPdu.getComponentByPosition(0)
                    contextName = scopedPdu.getComponentByPosition(1)

                    raise error.StatusInformation(
                        errorIndication=errind.unknownEngineID,
                        oid=usmStatsUnknownEngineIDs.name,
                        val=usmStatsUnknownEngineIDs.syntax,
                        securityStateReference=securityStateReference,
                        securityLevel=1,  # no keys for a foreign engine ID
                        contextEngineId=contextEngineId,
                        contextName=contextName,
                        scopedPDU=scopedPdu,
                        maxSizeResponseScopedPDU=maxSizeResponseScopedPDU,
                    )
                else:
                    debug.logger & debug.FLAG_SM and debug.logger(
                        "processIncomingMsg: will not discover EngineID"
                    )
                    self._cache.pop(securityStateReference)
                    raise error.StatusInformation(
                        errorIndication=errind.unknownEngineID
                    )

        msgUserName = securityParameters.getComponentByPosition(3)

        debug.logger & debug.FLAG_SM and debug.logger(
            "processIncomingMsg: read from securityParams msgAuthoritativeEngineId {!r} msgUserName {!r}".format(
                msgAuthoritativeEngineId, msgUserName
            )
        )

        # the user is not known for that engine, so only a Report may pass
        reportOnly = False

        if msgUserName:
            # 3.2.4
            try:
                try:
                    (
                        usmUserName,
                        usmUserSecurityName,
                        usmUserAuthProtocol,
                        usmUserAuthKeyLocalized,
                        usmUserPrivProtocol,
                        usmUserPrivKeyLocalized,
                    ) = self.__get_user_info(
                        snmpEngine.message_dispatcher.mib_instrum_controller,
                        msgAuthoritativeEngineId,
                        msgUserName,
                    )
                    debug.logger & debug.FLAG_SM and debug.logger(
                        "processIncomingMsg: read user info from LCD"
                    )

                except NoSuchInstanceError:
                    (
                        usmUserName,
                        usmUserSecurityName,
                        usmUserAuthProtocol,
                        usmUserAuthKeyLocalized,
                        usmUserPrivProtocol,
                        usmUserPrivKeyLocalized,
                    ) = self.__get_user_info(
                        snmpEngine.message_dispatcher.mib_instrum_controller,
                        self.wildcard_security_engine_id,
                        msgUserName,
                    )
                    debug.logger & debug.FLAG_SM and debug.logger(
                        "processIncomingMsg: read wildcard user info from LCD"
                    )

            except (NoSuchInstanceError, UserNotActiveError):
                debug.logger & debug.FLAG_SM and debug.logger(
                    "processIncomingMsg: unknown securityEngineID {!r} msgUserName {!r}".format(
                        msgAuthoritativeEngineId, msgUserName
                    )
                )

                # Another engine may answer with a Report that names the user
                # of the request, for instance to say that it is not the engine
                # the request was meant for. This engine then has no such user
                # for it, and needs none: such a Report carries no keys.
                if securityLevel == 1 and msgAuthoritativeEngineId != snmpEngineID:
                    reportOnly = True
                    usmUserName = usmUserSecurityName = b""
                    usmUserAuthProtocol = noauth.NoAuth.SERVICE_ID
                    usmUserPrivProtocol = nopriv.NoPriv.SERVICE_ID
                    usmUserAuthKeyLocalized = usmUserPrivKeyLocalized = None

                else:
                    (usmStatsUnknownUserNames,) = mibBuilder.import_symbols(  # type: ignore
                        "__SNMP-USER-BASED-SM-MIB", "usmStatsUnknownUserNames"
                    )
                    usmStatsUnknownUserNames.syntax += 1

                    raise error.StatusInformation(
                        errorIndication=errind.unknownSecurityName,
                        oid=usmStatsUnknownUserNames.name,
                        val=usmStatsUnknownUserNames.syntax,
                        securityStateReference=securityStateReference,
                        securityLevel=securityLevel,
                        contextEngineId=contextEngineId,
                        contextName=contextName,
                        msgUserName=msgUserName,
                        maxSizeResponseScopedPDU=maxSizeResponseScopedPDU,
                    )

            except PyAsn1Error:
                debug.logger & debug.FLAG_SM and debug.logger(
                    f"processIncomingMsg: {sys.exc_info()[1]}"
                )
                (snmpInGenErrs,) = mibBuilder.import_symbols(  # type: ignore
                    "__SNMPv2-MIB", "snmpInGenErrs"
                )
                snmpInGenErrs.syntax += 1
                self._cache.pop(securityStateReference)
                raise error.StatusInformation(errorIndication=errind.invalidMsg)
        else:
            # Empty username is only used for engineID discovery, which is
            # always noAuthNoPriv: there is no key to verify anything with
            if securityLevel != 1:
                (usmStatsUnknownUserNames,) = mibBuilder.import_symbols(  # type: ignore
                    "__SNMP-USER-BASED-SM-MIB", "usmStatsUnknownUserNames"
                )
                usmStatsUnknownUserNames.syntax += 1
                raise error.StatusInformation(
                    errorIndication=errind.unknownSecurityName,
                    oid=usmStatsUnknownUserNames.name,
                    val=usmStatsUnknownUserNames.syntax,
                    securityStateReference=securityStateReference,
                    securityLevel=securityLevel,
                    contextEngineId=contextEngineId,
                    contextName=contextName,
                    msgUserName=msgUserName,
                    maxSizeResponseScopedPDU=maxSizeResponseScopedPDU,
                )

            usmUserName = usmUserSecurityName = b""
            usmUserAuthProtocol = noauth.NoAuth.SERVICE_ID
            usmUserPrivProtocol = nopriv.NoPriv.SERVICE_ID
            usmUserAuthKeyLocalized = usmUserPrivKeyLocalized = None

        debug.logger & debug.FLAG_SM and debug.logger(
            "processIncomingMsg: now have usmUserName {!r} usmUserSecurityName {!r} usmUserAuthProtocol {!r} usmUserPrivProtocol {!r} for msgUserName {!r}".format(
                usmUserName,
                usmUserSecurityName,
                usmUserAuthProtocol,
                usmUserPrivProtocol,
                msgUserName,
            )
        )

        # 3.2.11 (moved up here to let Reports be authenticated & encrypted)
        self._cache.pop(securityStateReference)
        securityStateReference = self._cache.push(
            msgUserName=securityParameters.getComponentByPosition(3),
            usmUserSecurityName=usmUserSecurityName,
            usmUserAuthProtocol=usmUserAuthProtocol,
            usmUserAuthKeyLocalized=usmUserAuthKeyLocalized,
            usmUserPrivProtocol=usmUserPrivProtocol,
            usmUserPrivKeyLocalized=usmUserPrivKeyLocalized,
        )

        msgAuthoritativeEngineBoots = securityParameters.getComponentByPosition(1)
        msgAuthoritativeEngineTime = securityParameters.getComponentByPosition(2)

        snmpEngine.observer.store_execution_context(
            snmpEngine,
            "rfc3414.processIncomingMsg",
            dict(
                securityEngineId=msgAuthoritativeEngineId,
                snmpEngineBoots=msgAuthoritativeEngineBoots,
                snmpEngineTime=msgAuthoritativeEngineTime,
                userName=usmUserName,
                securityName=usmUserSecurityName,
                authProtocol=usmUserAuthProtocol,
                authKey=usmUserAuthKeyLocalized,
                privProtocol=usmUserPrivProtocol,
                privKey=usmUserPrivKeyLocalized,
            ),
        )
        snmpEngine.observer.clear_execution_context(
            snmpEngine, "rfc3414.processIncomingMsg"
        )

        # 3.2.5
        if msgAuthoritativeEngineId == snmpEngineID:
            # Authoritative SNMP engine: make sure securityLevel is sufficient
            badSecIndication = None
            if securityLevel == 3:
                if usmUserAuthProtocol == noauth.NoAuth.SERVICE_ID:
                    badSecIndication = "authPriv wanted while auth not expected"
                if usmUserPrivProtocol == nopriv.NoPriv.SERVICE_ID:
                    badSecIndication = "authPriv wanted while priv not expected"
            elif securityLevel == 2:
                if usmUserAuthProtocol == noauth.NoAuth.SERVICE_ID:
                    badSecIndication = "authNoPriv wanted while auth not expected"
                if usmUserPrivProtocol != nopriv.NoPriv.SERVICE_ID:
                    # 4 (discovery phase always uses authenticated messages)
                    if msgAuthoritativeEngineBoots or msgAuthoritativeEngineTime:
                        badSecIndication = "authNoPriv wanted while priv expected"

            elif securityLevel == 1:
                if usmUserAuthProtocol != noauth.NoAuth.SERVICE_ID:
                    badSecIndication = "noAuthNoPriv wanted while auth expected"
                if usmUserPrivProtocol != nopriv.NoPriv.SERVICE_ID:
                    badSecIndication = "noAuthNoPriv wanted while priv expected"
            if badSecIndication:
                (usmStatsUnsupportedSecLevels,) = mibBuilder.import_symbols(  # type: ignore
                    "__SNMP-USER-BASED-SM-MIB", "usmStatsUnsupportedSecLevels"
                )
                usmStatsUnsupportedSecLevels.syntax += 1
                debug.logger & debug.FLAG_SM and debug.logger(
                    "processIncomingMsg: reporting inappropriate security level for user {}: {}".format(
                        msgUserName, badSecIndication
                    )
                )
                raise error.StatusInformation(
                    errorIndication=errind.unsupportedSecurityLevel,
                    oid=usmStatsUnsupportedSecLevels.name,
                    val=usmStatsUnsupportedSecLevels.syntax,
                    securityStateReference=securityStateReference,
                    securityLevel=securityLevel,
                    contextEngineId=contextEngineId,
                    contextName=contextName,
                    msgUserName=msgUserName,
                    maxSizeResponseScopedPDU=maxSizeResponseScopedPDU,
                )

        # 3.2.6
        if securityLevel in (1, 2, 3):
            if securityLevel in (2, 3) and usmUserName:
                if usmUserAuthProtocol in self.AUTH_SERVICES:
                    authHandler = self.AUTH_SERVICES[usmUserAuthProtocol]
                else:
                    self._cache.pop(securityStateReference)
                    raise error.StatusInformation(
                        errorIndication=errind.authenticationFailure
                    )

                authenticationParameters = securityParameters.getComponentByPosition(4)
                try:
                    authHandler.authenticate_incoming_message(
                        usmUserAuthKeyLocalized, authenticationParameters, wholeMsg
                    )

                except error.StatusInformation:
                    (usmStatsWrongDigests,) = mibBuilder.import_symbols(  # type: ignore
                        "__SNMP-USER-BASED-SM-MIB", "usmStatsWrongDigests"
                    )
                    usmStatsWrongDigests.syntax += 1
                    raise error.StatusInformation(
                        errorIndication=errind.authenticationFailure,
                        oid=usmStatsWrongDigests.name,
                        val=usmStatsWrongDigests.syntax,
                        securityStateReference=securityStateReference,
                        securityLevel=securityLevel,
                        contextEngineId=contextEngineId,
                        contextName=contextName,
                        msgUserName=msgUserName,
                        maxSizeResponseScopedPDU=maxSizeResponseScopedPDU,
                    )

                debug.logger & debug.FLAG_SM and debug.logger(
                    "processIncomingMsg: incoming msg authenticated"
                )

            # Learn the timeline of an engine from its first authenticated
            # message. After that just 3.2.7b.1 may move it forward, or else a
            # replayed message would be checked against its own timestamps.
            # Entries do not expire for the same reason
            if (
                securityLevel > 1
                and msgAuthoritativeEngineId != snmpEngineID
                and (
                    msgAuthoritativeEngineId not in self.__timeline
                    or msgAuthoritativeEngineId in self.__unverifiedEngines
                )
            ):
                self.__unverifiedEngines.discard(msgAuthoritativeEngineId)
                self.__timeline[msgAuthoritativeEngineId] = (
                    securityParameters.getComponentByPosition(1),
                    securityParameters.getComponentByPosition(2),
                    securityParameters.getComponentByPosition(2),
                    int(time.time()),
                )

                debug.logger & debug.FLAG_SM and debug.logger(
                    f"processIncomingMsg: store timeline for securityEngineID {msgAuthoritativeEngineId!r}"
                )

        # 3.2.7
        if securityLevel == 3 or securityLevel == 2:
            if msgAuthoritativeEngineId == snmpEngineID:
                # Authoritative SNMP engine: use local notion (SF bug #1649032)
                (snmpEngineBoots, snmpEngineTime) = mibBuilder.import_symbols(  # type: ignore
                    "__SNMP-FRAMEWORK-MIB", "snmpEngineBoots", "snmpEngineTime"
                )
                snmpEngineBoots = snmpEngineBoots.syntax
                snmpEngineTime = snmpEngineTime.syntax.clone()
                idleTime = 0
                debug.logger & debug.FLAG_SM and debug.logger(
                    "processIncomingMsg: read snmpEngineBoots ({}), snmpEngineTime ({}) from LCD".format(
                        snmpEngineBoots, snmpEngineTime
                    )
                )
            else:
                # Non-authoritative SNMP engine: use cached estimates
                if msgAuthoritativeEngineId in self.__timeline:
                    (
                        snmpEngineBoots,
                        snmpEngineTime,
                        latestReceivedEngineTime,
                        latestUpdateTimestamp,
                    ) = self.__timeline[msgAuthoritativeEngineId]
                    # time passed since last talk with this SNMP engine
                    idleTime = int(time.time()) - latestUpdateTimestamp
                    debug.logger & debug.FLAG_SM and debug.logger(
                        "processIncomingMsg: read timeline snmpEngineBoots {} snmpEngineTime {} for msgAuthoritativeEngineId {!r}, idle time {} secs".format(
                            snmpEngineBoots,
                            snmpEngineTime,
                            msgAuthoritativeEngineId,
                            idleTime,
                        )
                    )
                else:
                    raise error.ProtocolError("Peer SNMP engine info missing")

            # 3.2.7a
            if msgAuthoritativeEngineId == snmpEngineID:
                if (
                    snmpEngineBoots == 2147483647
                    or snmpEngineBoots != msgAuthoritativeEngineBoots
                    or abs(
                        idleTime + int(snmpEngineTime) - int(msgAuthoritativeEngineTime)
                    )
                    > 150
                ):
                    (usmStatsNotInTimeWindows,) = mibBuilder.import_symbols(  # type: ignore
                        "__SNMP-USER-BASED-SM-MIB", "usmStatsNotInTimeWindows"
                    )
                    usmStatsNotInTimeWindows.syntax += 1
                    raise error.StatusInformation(
                        errorIndication=errind.notInTimeWindow,
                        oid=usmStatsNotInTimeWindows.name,
                        val=usmStatsNotInTimeWindows.syntax,
                        securityStateReference=securityStateReference,
                        securityLevel=2,
                        contextEngineId=contextEngineId,
                        contextName=contextName,
                        msgUserName=msgUserName,
                        maxSizeResponseScopedPDU=maxSizeResponseScopedPDU,
                    )
            # 3.2.7b
            else:
                # 3.2.7b.1
                # noinspection PyUnboundLocalVariable
                if (
                    msgAuthoritativeEngineBoots > snmpEngineBoots
                    or msgAuthoritativeEngineBoots == snmpEngineBoots
                    and msgAuthoritativeEngineTime > latestReceivedEngineTime
                ):
                    self.__timeline[msgAuthoritativeEngineId] = (
                        msgAuthoritativeEngineBoots,
                        msgAuthoritativeEngineTime,
                        msgAuthoritativeEngineTime,
                        int(time.time()),
                    )
                    # 3.2.7b.2 applies to the updated notion, or else a fresh
                    # message from a peer whose clock was paused looks stale
                    snmpEngineBoots = msgAuthoritativeEngineBoots
                    snmpEngineTime = msgAuthoritativeEngineTime
                    idleTime = 0

                    debug.logger & debug.FLAG_SM and debug.logger(
                        "processIncomingMsg: stored timeline msgAuthoritativeEngineBoots {} msgAuthoritativeEngineTime {} for msgAuthoritativeEngineId {!r}".format(
                            msgAuthoritativeEngineBoots,
                            msgAuthoritativeEngineTime,
                            msgAuthoritativeEngineId,
                        )
                    )

                # 3.2.7b.2
                if (
                    snmpEngineBoots == 2147483647
                    or msgAuthoritativeEngineBoots < snmpEngineBoots
                    or msgAuthoritativeEngineBoots == snmpEngineBoots
                    # only messages older than our notion are stale
                    and idleTime + int(snmpEngineTime) - int(msgAuthoritativeEngineTime)
                    > 150
                ):
                    self._cache.pop(securityStateReference)
                    raise error.StatusInformation(
                        errorIndication=errind.notInTimeWindow, msgUserName=msgUserName
                    )

        # 3.2.8a
        if securityLevel == 3:
            if usmUserPrivProtocol in self.PRIV_SERVICES:
                privHandler = self.PRIV_SERVICES[usmUserPrivProtocol]
            else:
                self._cache.pop(securityStateReference)
                raise error.StatusInformation(
                    errorIndication=errind.decryptionError, msgUserName=msgUserName
                )
            encryptedPDU = scopedPduData.getComponentByPosition(1)
            if encryptedPDU is None:  # no ciphertext
                raise error.StatusInformation(
                    errorIndication=errind.decryptionError, msgUserName=msgUserName
                )

            try:
                decryptedData = privHandler.decrypt_data(
                    usmUserPrivKeyLocalized,
                    (
                        securityParameters.getComponentByPosition(1),
                        securityParameters.getComponentByPosition(2),
                        securityParameters.getComponentByPosition(5),
                    ),
                    encryptedPDU,
                )
                debug.logger & debug.FLAG_SM and debug.logger(
                    "processIncomingMsg: PDU deciphered into %s"
                    % debug.hexdump(decryptedData)
                )

            except error.StatusInformation:
                (usmStatsDecryptionErrors,) = mibBuilder.import_symbols(  # type: ignore
                    "__SNMP-USER-BASED-SM-MIB", "usmStatsDecryptionErrors"
                )
                usmStatsDecryptionErrors.syntax += 1
                raise error.StatusInformation(
                    errorIndication=errind.decryptionError,
                    oid=usmStatsDecryptionErrors.name,
                    val=usmStatsDecryptionErrors.syntax,
                    securityStateReference=securityStateReference,
                    securityLevel=securityLevel,
                    contextEngineId=contextEngineId,
                    contextName=contextName,
                    msgUserName=msgUserName,
                    maxSizeResponseScopedPDU=maxSizeResponseScopedPDU,
                )
            scopedPduSpec = scopedPduData.setComponentByPosition(
                0
            ).getComponentByPosition(0)
            try:
                scopedPDU, rest = verdec.decode_message(
                    decryptedData, asn1Spec=scopedPduSpec
                )

            except PyAsn1Error:
                debug.logger & debug.FLAG_SM and debug.logger(
                    "processIncomingMsg: scopedPDU decoder failed %s"
                    % sys.exc_info()[0]
                )
                (usmStatsDecryptionErrors,) = mibBuilder.import_symbols(  # type: ignore
                    "__SNMP-USER-BASED-SM-MIB", "usmStatsDecryptionErrors"
                )
                usmStatsDecryptionErrors.syntax += 1
                raise error.StatusInformation(
                    errorIndication=errind.decryptionError,
                    oid=usmStatsDecryptionErrors.name,
                    val=usmStatsDecryptionErrors.syntax,
                    securityStateReference=securityStateReference,
                    securityLevel=securityLevel,
                    contextEngineId=contextEngineId,
                    contextName=contextName,
                    msgUserName=msgUserName,
                    maxSizeResponseScopedPDU=maxSizeResponseScopedPDU,
                )

            if eoo.endOfOctets.isSameTypeWith(scopedPDU):
                raise error.StatusInformation(
                    errorIndication=errind.decryptionError, msgUserName=msgUserName
                )
        else:
            # 3.2.8b
            scopedPDU = scopedPduData.getComponentByPosition(0)
            if scopedPDU is None:  # no plaintext
                raise error.StatusInformation(
                    errorIndication=errind.decryptionError, msgUserName=msgUserName
                )

        debug.logger & debug.FLAG_SM and debug.logger(
            "processIncomingMsg: scopedPDU decoded %s" % scopedPDU.prettyPrint()
        )

        # 3.2.10
        securityName = usmUserSecurityName

        debug.logger & debug.FLAG_SM and debug.logger(
            "processIncomingMsg: cached msgUserName {} info by securityStateReference {}".format(
                msgUserName, securityStateReference
            )
        )

        # Delayed to include details
        if not msgUserName and not msgAuthoritativeEngineId:
            (usmStatsUnknownUserNames,) = mibBuilder.import_symbols(  # type: ignore
                "__SNMP-USER-BASED-SM-MIB", "usmStatsUnknownUserNames"
            )
            usmStatsUnknownUserNames.syntax += 1
            raise error.StatusInformation(
                errorIndication=errind.unknownSecurityName,
                oid=usmStatsUnknownUserNames.name,
                val=usmStatsUnknownUserNames.syntax,
                securityStateReference=securityStateReference,
                securityEngineID=msgAuthoritativeEngineId,
                securityLevel=securityLevel,
                contextEngineId=contextEngineId,
                contextName=contextName,
                msgUserName=msgUserName,
                maxSizeResponseScopedPDU=maxSizeResponseScopedPDU,
                PDU=scopedPDU,
            )

        # Engine discovery never carries notifications, so do not let one
        # reach the application without a user; and without the user it
        # names, a message can only be a Report
        pduType = scopedPDU["data"].getComponent().tagSet
        if (not msgUserName and pduType in rfc3411.NOTIFICATION_CLASS_PDUS) or (
            reportOnly and pduType not in rfc3411.INTERNAL_CLASS_PDUS
        ):
            (usmStatsUnknownUserNames,) = mibBuilder.import_symbols(  # type: ignore
                "__SNMP-USER-BASED-SM-MIB", "usmStatsUnknownUserNames"
            )
            usmStatsUnknownUserNames.syntax += 1
            raise error.StatusInformation(
                errorIndication=errind.unknownSecurityName,
                oid=usmStatsUnknownUserNames.name,
                val=usmStatsUnknownUserNames.syntax,
                securityStateReference=securityStateReference,
                securityLevel=securityLevel,
                contextEngineId=contextEngineId,
                contextName=contextName,
                msgUserName=msgUserName,
                maxSizeResponseScopedPDU=maxSizeResponseScopedPDU,
            )

        # 3.2.12
        return (
            msgAuthoritativeEngineId,
            securityName,
            scopedPDU,
            maxSizeResponseScopedPDU,
            securityStateReference,
        )

    def learn_discovered_timeline(self, securityEngineId, securityParameters):
        """Take engine boots and time from a discovery Report.

        Saves the round trip that would otherwise be needed to synchronize the
        clocks. The Report is not authenticated, so the values only serve until
        an authenticated message arrives, and never replace ones learned from
        such a message. The caller must have matched the Report to a request of
        its own.
        """
        if (
            securityEngineId in self.__timeline
            and securityEngineId not in self.__unverifiedEngines
        ):
            return

        securityParameters, _ = decoder.decode(
            securityParameters, asn1Spec=self.__securityParametersSpec
        )
        engineTime = securityParameters.getComponentByPosition(2)
        self.__timeline[securityEngineId] = (
            securityParameters.getComponentByPosition(1),
            engineTime,
            engineTime,
            int(time.time()),
        )
        self.__unverifiedEngines.add(securityEngineId)
