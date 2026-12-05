import 'package:flutter/material.dart';

import '../../../core/localization/locale_scope.dart';
import '../../../core/widgets/section_card.dart';
import '../../../core/widgets/status_banner.dart';

/// Android message sharing & honest platform boundary card.
class AndroidMessageIntegrationCard extends StatefulWidget {
  const AndroidMessageIntegrationCard({super.key});

  @override
  State<AndroidMessageIntegrationCard> createState() =>
      _AndroidMessageIntegrationCardState();
}

class _AndroidMessageIntegrationCardState
    extends State<AndroidMessageIntegrationCard> {
  bool _acceptSharedText = true;

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    return SectionCard(
      title: l10n.t('android_msg_title'),
      subtitle: l10n.t('android_msg_sub'),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          InfoBanner(
            isWarning: true,
            icon: Icons.policy_outlined,
            message: l10n.t('android_msg_notice'),
          ),
          const SizedBox(height: 10),
          SwitchListTile.adaptive(
            contentPadding: EdgeInsets.zero,
            value: _acceptSharedText,
            onChanged: (v) => setState(() => _acceptSharedText = v),
            title: Text(
              l10n.t('accept_share_intents'),
              style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w500),
            ),
            subtitle: Text(
              l10n.t('accept_share_intents_sub'),
              style: const TextStyle(fontSize: 12.5),
            ),
          ),
        ],
      ),
    );
  }
}
