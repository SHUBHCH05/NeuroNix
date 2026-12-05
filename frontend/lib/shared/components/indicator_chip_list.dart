import 'package:flutter/material.dart';

import '../../core/theme/app_colors.dart';

class IndicatorChipList extends StatelessWidget {
  const IndicatorChipList({
    required this.items,
    this.icon = Icons.label_outline,
    this.backgroundColor = AppColors.surfaceSubtle,
    this.borderColor = AppColors.border,
    this.textColor = AppColors.textPrimary,
    super.key,
  });

  final List<String> items;
  final IconData icon;
  final Color backgroundColor;
  final Color borderColor;
  final Color textColor;

  @override
  Widget build(BuildContext context) {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: items.map((item) {
        return Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
          decoration: BoxDecoration(
            color: backgroundColor,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: borderColor),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              Icon(icon, size: 14, color: textColor),
              const SizedBox(width: 6),
              Flexible(
                child: SelectableText(
                  item,
                  style: TextStyle(
                    fontSize: 12.5,
                    color: textColor,
                    fontWeight: FontWeight.w500,
                  ),
                ),
              ),
            ],
          ),
        );
      }).toList(),
    );
  }
}
