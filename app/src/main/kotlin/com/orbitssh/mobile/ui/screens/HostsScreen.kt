package com.orbitssh.mobile.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.outlined.Star
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.orbitssh.core.model.HostFilter
import com.orbitssh.core.model.HostGroup
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.WorkspaceSpace
import com.orbitssh.mobile.R
import com.orbitssh.mobile.ui.OrbitUiState
import com.orbitssh.mobile.ui.theme.OrbitMidnight

@Composable
fun HostsScreen(
    state: OrbitUiState,
    connectedHostIds: Set<String>,
    onToggleSpace: () -> Unit,
    onAddHost: () -> Unit,
    onQueryChange: (String) -> Unit,
    onFilterSelect: (HostFilter) -> Unit,
    onGroupSelect: (HostGroup) -> Unit,
    onToggleFavorite: (String) -> Unit,
    onConnectHost: (HostProfile, Boolean) -> Unit,
    onEditHost: (HostProfile) -> Unit,
    modifier: Modifier = Modifier,
) {
    val hosts = state.visibleHosts

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(OrbitMidnight.Canvas),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Image(
                        painter = painterResource(R.drawable.orbitssh_logo),
                        contentDescription = stringResource(R.string.brand_desc),
                        modifier = Modifier
                            .size(28.dp)
                            .clip(RoundedCornerShape(7.dp)),
                    )
                    Text(
                        text = stringResource(R.string.app_name),
                        color = OrbitMidnight.Foreground,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Surface(
                        onClick = onToggleSpace,
                        shape = RoundedCornerShape(999.dp),
                        color = OrbitMidnight.Panel,
                        border = BorderStroke(1.dp, OrbitMidnight.Border),
                    ) {
                        Text(
                            text = stringResource(
                                if (state.hostSpace == WorkspaceSpace.TEAM) R.string.space_team
                                else R.string.space_personal,
                            ) + " ▾",
                            color = if (state.hostSpace == WorkspaceSpace.TEAM) OrbitMidnight.Primary else OrbitMidnight.Muted,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        )
                    }
                }
                Spacer(Modifier.width(8.dp))
                Surface(
                    onClick = onAddHost,
                    shape = RoundedCornerShape(10.dp),
                    color = OrbitMidnight.Primary,
                    modifier = Modifier.size(44.dp),
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = Icons.Default.Add,
                            contentDescription = stringResource(R.string.add_host),
                            tint = OrbitMidnight.OnPrimary,
                        )
                    }
                }
            }

            if (state.alternateWorkspaceActive) {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = OrbitMidnight.Warning.copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, OrbitMidnight.Warning.copy(alpha = 0.35f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = stringResource(R.string.alt_workspace_banner),
                        color = OrbitMidnight.Warning,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    )
                }
            } else if (state.hostSpace == WorkspaceSpace.TEAM) {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = OrbitMidnight.Primary.copy(alpha = 0.10f),
                    border = BorderStroke(1.dp, OrbitMidnight.Primary.copy(alpha = 0.25f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = stringResource(R.string.team_role_banner),
                        color = OrbitMidnight.Primary,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    )
                }
            }

            OutlinedTextField(
                value = state.hostQuery,
                onValueChange = onQueryChange,
                placeholder = {
                    Text(
                        text = stringResource(R.string.search_hosts),
                        color = OrbitMidnight.Muted,
                        fontSize = 13.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                },
                leadingIcon = {
                    Icon(Icons.Default.Search, contentDescription = null, tint = OrbitMidnight.Muted)
                },
                singleLine = true,
                shape = RoundedCornerShape(10.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = OrbitMidnight.Primary,
                    unfocusedBorderColor = OrbitMidnight.Border,
                    focusedContainerColor = OrbitMidnight.Panel,
                    unfocusedContainerColor = OrbitMidnight.Panel,
                    focusedTextColor = OrbitMidnight.Foreground,
                    unfocusedTextColor = OrbitMidnight.Foreground,
                    cursorColor = OrbitMidnight.Primary,
                ),
                modifier = Modifier.fillMaxWidth(),
            )

            Row(
                horizontalArrangement = Arrangement.spacedBy(20.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                listOf(
                    HostFilter.ALL to R.string.filter_all,
                    HostFilter.FAVORITES to R.string.filter_fav,
                    HostFilter.RECENT to R.string.filter_recent,
                ).forEach { (filter, labelRes) ->
                    val selected = state.hostFilter == filter
                    Column(
                        modifier = Modifier
                            .clickable { onFilterSelect(filter) }
                            .padding(vertical = 4.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text(
                            text = stringResource(labelRes),
                            color = if (selected) OrbitMidnight.Primary else OrbitMidnight.Muted,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Medium,
                        )
                        Spacer(Modifier.height(4.dp))
                        Box(
                            modifier = Modifier
                                .width(28.dp)
                                .height(2.dp)
                                .background(if (selected) OrbitMidnight.Primary else OrbitMidnight.Canvas),
                        )
                    }
                }
            }

            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
            ) {
                listOf(
                    HostGroup.ALL to R.string.group_all,
                    HostGroup.PRODUCTION to R.string.group_prod,
                    HostGroup.EDGE to R.string.group_edge,
                    HostGroup.DATABASE to R.string.group_db,
                ).forEach { (group, labelRes) ->
                    val active = state.hostGroup == group
                    Surface(
                        onClick = { onGroupSelect(group) },
                        shape = RoundedCornerShape(999.dp),
                        color = if (active) OrbitMidnight.Primary.copy(alpha = 0.16f) else OrbitMidnight.Panel,
                        border = BorderStroke(1.dp, if (active) OrbitMidnight.Primary.copy(alpha = 0.45f) else OrbitMidnight.Border),
                    ) {
                        Text(
                            text = stringResource(labelRes),
                            color = if (active) OrbitMidnight.Primary else OrbitMidnight.Muted,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                        )
                    }
                }
            }
        }

        HorizontalDivider(color = OrbitMidnight.Border)

        if (hosts.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(24.dp),
                contentAlignment = Alignment.Center,
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(stringResource(R.string.no_hosts), color = OrbitMidnight.Foreground, fontWeight = FontWeight.Medium)
                    Text(
                        stringResource(if (state.alternateWorkspaceActive) R.string.alt_workspace_banner else R.string.no_hosts_hint),
                        color = OrbitMidnight.Muted,
                        fontSize = 12.sp,
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                item { Spacer(Modifier.height(4.dp)) }
                items(hosts, key = { it.id }) { host ->
                    val isLive = host.id in connectedHostIds
                    val isPinned = state.knownHostPins.containsKey(host.trustKey)
                    HostCard(
                        host = host,
                        isLive = isLive,
                        isPinned = isPinned,
                        onConnect = { onConnectHost(host, false) },
                        onOpenSftp = { onConnectHost(host, true) },
                        onEdit = { onEditHost(host) },
                        onToggleFavorite = { onToggleFavorite(host.id) },
                    )
                }
                item { Spacer(Modifier.height(12.dp)) }
            }
        }
    }
}

@Composable
private fun HostCard(
    host: HostProfile,
    isLive: Boolean,
    isPinned: Boolean,
    onConnect: () -> Unit,
    onOpenSftp: () -> Unit,
    onEdit: () -> Unit,
    onToggleFavorite: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = OrbitMidnight.Panel,
        border = BorderStroke(1.dp, if (isLive) OrbitMidnight.Success.copy(alpha = 0.5f) else OrbitMidnight.Border),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clickable(onClick = onConnect)
                        .heightIn(min = 44.dp),
                    verticalArrangement = Arrangement.Center,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(8.dp)
                                .clip(CircleShape)
                                .background(
                                    when {
                                        isLive -> OrbitMidnight.Success
                                        isPinned -> OrbitMidnight.Muted.copy(alpha = 0.55f)
                                        else -> OrbitMidnight.Warning
                                    },
                                ),
                        )
                        Text(
                            text = host.name,
                            color = OrbitMidnight.Foreground,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        if (!isPinned) {
                            Surface(
                                shape = RoundedCornerShape(4.dp),
                                color = OrbitMidnight.Warning.copy(alpha = 0.14f),
                            ) {
                                Text(
                                    text = stringResource(R.string.unpinned_badge),
                                    color = OrbitMidnight.Warning,
                                    fontSize = 11.sp,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                )
                            }
                        }
                    }
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = "${host.username}@${host.hostname}:${host.port}",
                        color = OrbitMidnight.Muted,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                IconButton(onClick = onToggleFavorite) {
                    Icon(
                        imageVector = if (host.favorite) Icons.Default.Star else Icons.Outlined.Star,
                        contentDescription = stringResource(R.string.filter_fav),
                        tint = if (host.favorite) OrbitMidnight.Primary else OrbitMidnight.Muted,
                    )
                }
            }

            HorizontalDivider(color = OrbitMidnight.Border)

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier
                        .weight(1f)
                        .horizontalScroll(rememberScrollState()),
                ) {
                    host.jumpHostLabel?.let { jump ->
                        Surface(
                            shape = RoundedCornerShape(6.dp),
                            color = OrbitMidnight.Primary.copy(alpha = 0.12f),
                        ) {
                            Text(
                                text = stringResource(R.string.via_jump, jump),
                                color = OrbitMidnight.Primary,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                            )
                        }
                    }
                    host.tags.take(2).forEach { tag ->
                        Surface(
                            shape = RoundedCornerShape(6.dp),
                            color = OrbitMidnight.Control,
                        ) {
                            Text(
                                text = "#$tag",
                                color = OrbitMidnight.Muted,
                                fontSize = 11.sp,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                            )
                        }
                    }
                }
                Spacer(Modifier.width(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Surface(
                        onClick = onOpenSftp,
                        shape = RoundedCornerShape(8.dp),
                        color = OrbitMidnight.Control,
                    ) {
                        Text(
                            text = stringResource(R.string.sftp),
                            color = OrbitMidnight.Foreground,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        )
                    }
                    Surface(
                        onClick = onEdit,
                        shape = RoundedCornerShape(8.dp),
                        color = OrbitMidnight.Control,
                    ) {
                        Text(
                            text = stringResource(R.string.edit),
                            color = OrbitMidnight.Muted,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        )
                    }
                }
            }
        }
    }
}
