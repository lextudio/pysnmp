#
# This file is part of pysnmp software.
#
# Copyright (c) 2005-2020, Ilya Etingof <etingof@gmail.com>
# License: https://www.pysnmp.com/pysnmp/license.html
#
from typing import TYPE_CHECKING

from pysnmp import debug
from pysnmp.proto import errind, error
from pysnmp.smi.error import NoSuchInstanceError

if TYPE_CHECKING:
    from pysnmp.entity.engine import SnmpEngine


# 3.2
class Vacm:
    """View-based Access Control Model."""

    ACCESS_MODEL_ID = 3

    _power_of_two_sequences = (128, 64, 32, 16, 8, 4, 2, 1)

    def __init__(self):
        """Create a VACM instance."""
        self._contextBranchId = -1
        self._groupNameBranchId = -1
        self._accessBranchId = -1
        self._viewTreeBranchId = -1

        self._contextMap = {}
        self._groupNameMap = {}
        self._accessMap = {}
        self._viewTreeMap = {}

    def _add_access_entry(
        self,
        groupName,
        contextPrefix,
        securityModel,
        securityLevel,
        prefixMatch,
        readView,
        writeView,
        notifyView,
    ):
        if not groupName:
            return

        groups = self._accessMap

        try:
            views = groups[groupName]

        except KeyError:
            views = groups[groupName] = {}

        for viewType, viewName in (
            ("read", readView),
            ("write", writeView),
            ("notify", notifyView),
        ):
            try:
                matches = views[viewType]

            except KeyError:
                matches = views[viewType] = {}

            try:
                contexts = matches[prefixMatch]

            except KeyError:
                contexts = matches[prefixMatch] = {}

            try:
                models = contexts[contextPrefix]

            except KeyError:
                models = contexts[contextPrefix] = {}

            try:
                levels = models[securityModel]

            except KeyError:
                levels = models[securityModel] = {}

            levels[securityLevel] = viewName

    def _get_family_view_name(
        self, groupName, contextName, securityModel, securityLevel, viewType
    ):
        groups = self._accessMap

        try:
            views = groups[groupName]

        except KeyError:
            raise error.StatusInformation(errorIndication=errind.noGroupName)

        try:
            matches = views[viewType]

        except KeyError:
            raise error.StatusInformation(errorIndication=errind.noAccessEntry)

        try:
            # vacmAccessTable #2: exact match shortcut
            return matches[1][contextName][securityModel][securityLevel]

        except KeyError:
            pass

        # vacmAccessTable #2: fuzzy look-up

        candidates = []

        for match, names in matches.items():
            for context, models in names.items():
                if match == 1 and contextName != context:
                    continue

                if match == 2 and contextName[: len(context)] != context:
                    continue

                for model, levels in models.items():
                    # vacmAccessSecurityModel must match or be 'any' (0)
                    if model != securityModel and model != 0:
                        continue

                    for level, viewName in levels.items():
                        # vacmAccessSecurityLevel must not exceed the
                        # security level of the request
                        if level > securityLevel:
                            continue

                        # priorities:
                        # - matching securityModel (over 'any')
                        # - exact context name match
                        # - longer partial match
                        # - highest securityLevel
                        rating = securityModel == model, match == 1, len(context), level

                        candidates.append((rating, viewName))

        if not candidates:
            raise error.StatusInformation(errorIndication=errind.notInView)

        candidates.sort(key=lambda candidate: candidate[0], reverse=True)

        rating, viewName = candidates[0]
        return viewName

    def is_access_allowed(
        self,
        snmpEngine: "SnmpEngine",
        securityModel,
        securityName,
        securityLevel,
        viewType,
        contextName,
        variableName,
    ):
        """Check if access is allowed to requested MIB variable.

        Implements VACM check as per RFC 3415.

        Args:
            snmpEngine (SnmpEngine): SNMP engine.
            securityModel (int): SNMP security model ID.
            securityName (str): SNMP security name.
            securityLevel (int): SNMP security level.

            viewType (str): SNMP view type ('read', 'write', 'notify').
            contextName (str): SNMP context name.
            variableName (tuple): SNMP variable name.

        Raises:
            StatusInformation: If access is denied.
        """
        self.__check_access(
            snmpEngine,
            securityModel,
            securityName,
            securityLevel,
            viewType,
            contextName,
            variableName,
        )

    def is_subtree_visible(
        self,
        snmpEngine: "SnmpEngine",
        securityModel,
        securityName,
        securityLevel,
        viewType,
        contextName,
        variableName,
    ):
        """Check if access may be allowed to anything at or below a name.

        Lets a search skip whole subtrees. The instances found still have to
        be checked with :meth:`is_access_allowed`. Takes the same arguments.

        Raises:
            StatusInformation: If access is denied to the whole subtree.
        """
        self.__check_access(
            snmpEngine,
            securityModel,
            securityName,
            securityLevel,
            viewType,
            contextName,
            variableName,
            orBelow=True,
        )

    def get_next_visible(
        self,
        snmpEngine: "SnmpEngine",
        securityModel,
        securityName,
        securityLevel,
        viewType,
        contextName,
        variableName,
    ):
        """Tell where a search may go on from a name access is denied to.

        Takes the same arguments as :meth:`is_access_allowed`.

        Returns:
            The name itself if nothing can be skipped, or the first name after
            it that may be accessible, or None if there is no such name.
        """
        entries = self.__get_view(
            snmpEngine,
            securityModel,
            securityName,
            securityLevel,
            viewType,
            contextName,
        )
        variableName = tuple(variableName)
        accessAllowed, nextName = False, None

        # Access only changes where one of the subtrees begins or ends
        for subtree, _, ignoredSubOids, included in entries:
            if ignoredSubOids:
                return variableName  # may match anywhere

            subtree = tuple(subtree)
            if subtree > variableName:
                boundary = subtree
            elif variableName[: len(subtree)] == subtree:
                accessAllowed = included
                if not subtree:
                    continue  # everything, so it does not end
                boundary = subtree[:-1] + (subtree[-1] + 1,)
            else:
                continue

            if nextName is None or boundary < nextName:
                nextName = boundary

        return variableName if accessAllowed else nextName

    def __check_access(
        self,
        snmpEngine: "SnmpEngine",
        securityModel,
        securityName,
        securityLevel,
        viewType,
        contextName,
        variableName,
        orBelow=False,
    ):
        debug.logger & debug.FLAG_ACL and debug.logger(
            "isAccessAllowed: securityModel %s, securityName %s, "
            "securityLevel %s, viewType %s, contextName %s for "
            "variableName %s"
            % (
                securityModel,
                securityName,
                securityLevel,
                viewType,
                contextName,
                variableName,
            )
        )

        entries = self.__get_view(
            snmpEngine,
            securityModel,
            securityName,
            securityLevel,
            viewType,
            contextName,
        )

        accessAllowed = False

        for entry in entries:
            subtree, pattern, ignoredSubOids, included = entry

            # a shorter name never matches, whatever the mask
            if len(variableName) < len(subtree):
                if (
                    orBelow
                    and included
                    and all(
                        idx in ignoredSubOids or subOid == pattern[idx]
                        for idx, subOid in enumerate(variableName)
                    )
                ):
                    return  # the subtree is below the name
                continue

            if ignoredSubOids:
                subOids = list(variableName)

                for ignoredSubOid in ignoredSubOids:
                    subOids[ignoredSubOid] = 0

                normalizedVariableName = subtree.clone(subOids)

            else:
                normalizedVariableName = variableName

            if pattern.isPrefixOf(normalizedVariableName):
                accessAllowed = included

        # 3.2.5c
        if not accessAllowed:
            raise error.StatusInformation(errorIndication=errind.notInView)

    def __get_view(
        self,
        snmpEngine: "SnmpEngine",
        securityModel,
        securityName,
        securityLevel,
        viewType,
        contextName,
    ):
        """Return the entries of the view that applies, the last match wins."""
        # Rebuild contextName map if changed

        (vacmContextName,) = snmpEngine.get_mib_builder().import_symbols(  # type: ignore
            "SNMP-VIEW-BASED-ACM-MIB", "vacmContextName"
        )

        if self._contextBranchId != vacmContextName.branchVersionId:
            self._contextMap.clear()

            nextMibNode = vacmContextName

            while True:
                try:
                    nextMibNode = vacmContextName.getNextNode(nextMibNode.name)

                except NoSuchInstanceError:
                    break

                self._contextMap[nextMibNode.syntax] = True

            self._contextBranchId = vacmContextName.branchVersionId

        # 3.2.1
        if contextName not in self._contextMap:
            raise error.StatusInformation(errorIndication=errind.noSuchContext)

        # Rebuild groupName map if changed

        (vacmGroupName,) = snmpEngine.get_mib_builder().import_symbols(  # type: ignore
            "SNMP-VIEW-BASED-ACM-MIB", "vacmGroupName"
        )

        (vacmSecurityToGroupEntry, vacmSecurityToGroupStatus) = (
            snmpEngine.get_mib_builder().import_symbols(  # type: ignore
                "SNMP-VIEW-BASED-ACM-MIB",
                "vacmSecurityToGroupEntry",
                "vacmSecurityToGroupStatus",
            )
        )

        # a RowStatus change must invalidate the map as well
        groupBranchId = (
            vacmGroupName.branchVersionId,
            vacmSecurityToGroupStatus.branchVersionId,
        )

        if self._groupNameBranchId != groupBranchId:
            self._groupNameMap.clear()

            nextMibNode = vacmGroupName

            while True:
                try:
                    nextMibNode = vacmGroupName.getNextNode(nextMibNode.name)

                except NoSuchInstanceError:
                    break

                instId = nextMibNode.name[len(vacmGroupName.name) :]

                # only active rows take part in access control
                status = vacmSecurityToGroupStatus.getNode(
                    vacmSecurityToGroupStatus.name + instId
                ).syntax
                if (
                    not status.hasValue()
                    or status != 1
                    or not nextMibNode.syntax.hasValue()
                ):
                    continue

                indices = vacmSecurityToGroupEntry.getIndicesFromInstId(instId)

                self._groupNameMap[indices] = nextMibNode.syntax

            self._groupNameBranchId = groupBranchId

        # 3.2.2
        indices = securityModel, securityName

        try:
            groupName = self._groupNameMap[indices]

        except KeyError:
            raise error.StatusInformation(errorIndication=errind.noGroupName)

        # Rebuild access map if changed

        (vacmAccessStatus,) = snmpEngine.get_mib_builder().import_symbols(  # type: ignore
            "SNMP-VIEW-BASED-ACM-MIB", "vacmAccessStatus"
        )

        if self._accessBranchId != vacmAccessStatus.branchVersionId:
            (
                vacmAccessEntry,
                vacmAccessContextPrefix,
                vacmAccessSecurityModel,
                vacmAccessSecurityLevel,
                vacmAccessContextMatch,
                vacmAccessReadViewName,
                vacmAccessWriteViewName,
                vacmAccessNotifyViewName,
            ) = snmpEngine.get_mib_builder().import_symbols(  # type: ignore
                "SNMP-VIEW-BASED-ACM-MIB",
                "vacmAccessEntry",
                "vacmAccessContextPrefix",
                "vacmAccessSecurityModel",
                "vacmAccessSecurityLevel",
                "vacmAccessContextMatch",
                "vacmAccessReadViewName",
                "vacmAccessWriteViewName",
                "vacmAccessNotifyViewName",
            )

            self._accessMap.clear()

            nextMibNode = vacmAccessStatus

            while True:
                try:
                    nextMibNode = vacmAccessStatus.getNextNode(nextMibNode.name)

                except NoSuchInstanceError:
                    break

                # only active rows take part in access control
                if not nextMibNode.syntax.hasValue() or nextMibNode.syntax != 1:
                    continue

                instId = nextMibNode.name[len(vacmAccessStatus.name) :]

                indices = vacmAccessEntry.getIndicesFromInstId(instId)

                vacmGroupName = indices[0]

                self._add_access_entry(
                    vacmGroupName,
                    vacmAccessContextPrefix.getNode(
                        vacmAccessContextPrefix.name + instId
                    ).syntax,
                    vacmAccessSecurityModel.getNode(
                        vacmAccessSecurityModel.name + instId
                    ).syntax,
                    vacmAccessSecurityLevel.getNode(
                        vacmAccessSecurityLevel.name + instId
                    ).syntax,
                    vacmAccessContextMatch.getNode(
                        vacmAccessContextMatch.name + instId
                    ).syntax,
                    vacmAccessReadViewName.getNode(
                        vacmAccessReadViewName.name + instId
                    ).syntax,
                    vacmAccessWriteViewName.getNode(
                        vacmAccessWriteViewName.name + instId
                    ).syntax,
                    vacmAccessNotifyViewName.getNode(
                        vacmAccessNotifyViewName.name + instId
                    ).syntax,
                )

            self._accessBranchId = vacmAccessStatus.branchVersionId

        viewName = self._get_family_view_name(
            groupName, contextName, securityModel, securityLevel, viewType
        )

        # Rebuild family subtree map if changed

        (vacmViewTreeFamilyViewName,) = snmpEngine.get_mib_builder().import_symbols(  # type: ignore
            "SNMP-VIEW-BASED-ACM-MIB", "vacmViewTreeFamilyViewName"
        )

        (vacmViewTreeFamilyStatus,) = snmpEngine.get_mib_builder().import_symbols(  # type: ignore
            "SNMP-VIEW-BASED-ACM-MIB", "vacmViewTreeFamilyStatus"
        )

        # a RowStatus change must invalidate the map as well
        viewTreeBranchId = (
            vacmViewTreeFamilyViewName.branchVersionId,
            vacmViewTreeFamilyStatus.branchVersionId,
        )

        if self._viewTreeBranchId != viewTreeBranchId:
            (
                vacmViewTreeFamilySubtree,
                vacmViewTreeFamilyMask,
                vacmViewTreeFamilyType,
            ) = snmpEngine.get_mib_builder().import_symbols(  # type: ignore
                "SNMP-VIEW-BASED-ACM-MIB",
                "vacmViewTreeFamilySubtree",
                "vacmViewTreeFamilyMask",
                "vacmViewTreeFamilyType",
            )

            self._viewTreeMap.clear()

            powerOfTwo = [2**exp for exp in range(7, -1, -1)]

            nextMibNode = vacmViewTreeFamilyViewName

            while True:
                try:
                    nextMibNode = vacmViewTreeFamilyViewName.getNextNode(
                        nextMibNode.name
                    )

                except NoSuchInstanceError:
                    break

                instId = nextMibNode.name[len(vacmViewTreeFamilyViewName.name) :]

                # only active rows take part in access control
                status = vacmViewTreeFamilyStatus.getNode(
                    vacmViewTreeFamilyStatus.name + instId
                ).syntax
                if not status.hasValue() or status != 1:
                    continue

                if nextMibNode.syntax not in self._viewTreeMap:
                    self._viewTreeMap[nextMibNode.syntax] = []

                subtree = vacmViewTreeFamilySubtree.getNode(
                    vacmViewTreeFamilySubtree.name + instId
                ).syntax

                mask = vacmViewTreeFamilyMask.getNode(
                    vacmViewTreeFamilyMask.name + instId
                ).syntax

                mode = vacmViewTreeFamilyType.getNode(
                    vacmViewTreeFamilyType.name + instId
                ).syntax

                mask = mask.asNumbers()
                maskLength = min(len(mask) * 8, len(subtree))

                ignoredSubOids = [
                    i * 8 + j
                    for i, octet in enumerate(mask)
                    for j, bit in enumerate(powerOfTwo)
                    if not (bit & octet) and i * 8 + j < maskLength
                ]

                pattern = subtree

                if ignoredSubOids:
                    subOids = list(subtree)

                    for ignoredSubOid in ignoredSubOids:
                        subOids[ignoredSubOid] = 0

                    pattern = subtree.clone(subOids)

                entry = subtree, pattern, ignoredSubOids, mode == 1

                self._viewTreeMap[nextMibNode.syntax].append(entry)

            for entries in self._viewTreeMap.values():
                # the last match wins: the longest subtree, then the greatest
                # one as configured, i.e. regardless of the mask
                entries.sort(key=lambda x: (len(x[0]), x[0]))

            self._viewTreeBranchId = viewTreeBranchId

        # 3.2.5a
        indices = viewName

        try:
            return self._viewTreeMap[indices]

        except KeyError:
            raise error.StatusInformation(errorIndication=errind.notInView)
