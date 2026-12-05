import 'package:flutter/material.dart';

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
    return SectionCard(
      title: 'Android Message Integration',
      subtitle:
          'Share suspicious text directly to NeuroNix from any messaging app.',
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const InfoBanner(
            isWarning: true,
            icon: Icons.policy_outlined,
            message:
                'Android & store permission notice: NeuroNix never reads private messaging databases (such as encrypted chat apps) and does not request restricted background SMS inbox access. Use the system Share menu to send suspicious messages for analysis.',
          ),
          const SizedBox(height: 10),
          SwitchListTile.adaptive(
            contentPadding: EdgeInsets.zero,
            value: _acceptSharedText,
            onChanged: (v) => setState(() => _acceptSharedText = v),
            title: const Text(
              'Accept Android Share-to-NeuroNix text intents',
              style: TextStyle(fontSize: 14, fontWeight: FontWeight.w500),
            ),
            subtitle: const Text(
              'Pre-fills this form when you share a message from another app.',
              style: TextStyle(fontSize: 12.5),
            ),
          ),
        ],
      ),
    );
  }
}
