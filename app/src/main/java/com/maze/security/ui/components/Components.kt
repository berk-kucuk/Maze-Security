package com.maze.security.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.maze.security.domain.model.Severity
import com.maze.security.ui.theme.MazeAmber
import com.maze.security.ui.theme.MazeCyan
import com.maze.security.ui.theme.MazeGreen
import com.maze.security.ui.theme.MazeRed

@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text.uppercase(),
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = modifier
    )
}

/**
 * Frosted-glass surface used across the redesign: a translucent monochrome fill
 * with a hairline highlight border. On the OLED black canvas it reads as glass
 * without any real backdrop blur (which Compose can't cheaply do pre-API-31).
 */
@Composable
fun GlassCard(
    modifier: Modifier = Modifier,
    corner: Dp = 18.dp,
    onClick: (() -> Unit)? = null,
    content: @Composable () -> Unit
) {
    val shape = RoundedCornerShape(corner)
    val fg = MaterialTheme.colorScheme.onBackground
    var m = modifier
        .clip(shape)
        .background(fg.copy(alpha = 0.05f))
        .border(1.dp, fg.copy(alpha = 0.12f), shape)
    if (onClick != null) m = m.clickable(onClick = onClick)
    Box(m) { content() }
}

/** Square glass tile holding a tool's monochrome icon. */
@Composable
fun GlassIconTile(size: Dp = 46.dp, corner: Dp = 14.dp, content: @Composable () -> Unit) {
    val fg = MaterialTheme.colorScheme.onBackground
    val shape = RoundedCornerShape(corner)
    Box(
        modifier = Modifier
            .size(size)
            .clip(shape)
            .background(fg.copy(alpha = 0.07f))
            .border(1.dp, fg.copy(alpha = 0.10f), shape),
        contentAlignment = Alignment.Center
    ) { content() }
}

@Composable
fun Pill(text: String, color: Color, modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 10.dp, vertical = 4.dp)
    ) {
        Text(text, style = MaterialTheme.typography.labelSmall, color = color,
            fontWeight = FontWeight.SemiBold)
    }
}

/** Neutral (monochrome) pill for chrome labels like "NO ROOT". */
@Composable
fun NeutralPill(text: String, modifier: Modifier = Modifier) {
    val fg = MaterialTheme.colorScheme.onSurfaceVariant
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .border(1.dp, fg.copy(alpha = 0.30f), RoundedCornerShape(50))
            .padding(horizontal = 10.dp, vertical = 4.dp)
    ) {
        Text(text, style = MaterialTheme.typography.labelSmall, color = fg,
            fontWeight = FontWeight.Medium)
    }
}

@Composable
fun SeverityChip(severity: Severity, modifier: Modifier = Modifier) {
    Pill(severity.name, severityColor(severity), modifier)
}

fun severityColor(severity: Severity): Color = when (severity) {
    Severity.INFO -> MazeCyan
    Severity.LOW -> MazeGreen
    Severity.MEDIUM -> MazeAmber
    Severity.HIGH -> MazeAmber
    Severity.CRITICAL -> MazeRed
}

@Composable
fun InfoBanner(text: String, color: Color, modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(color.copy(alpha = 0.10f))
            .border(1.dp, color.copy(alpha = 0.25f), RoundedCornerShape(12.dp))
            .padding(14.dp)
    ) {
        Text(text, style = MaterialTheme.typography.bodyMedium, color = color)
    }
}
