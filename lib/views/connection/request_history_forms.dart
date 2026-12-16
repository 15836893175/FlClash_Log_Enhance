part of 'request_history.dart';

class _HistoryFilter {
  final DateTime? from;
  final DateTime? through;
  final String host;
  final String process;
  final String status;

  const _HistoryFilter({
    this.from,
    this.through,
    this.host = '',
    this.process = '',
    this.status = '',
  });

  String summary(AppLocalizations l) => [
    if (from != null) '${l.historyFrom} ${from!.show}',
    if (through != null) '${l.historyThrough} ${through!.show}',
    if (host.isNotEmpty) host,
    if (process.isNotEmpty) process,
    if (status.isNotEmpty) historyStatusLabel(l, status),
  ].join(' · ');
}

class _FilterForm extends StatefulWidget {
  final _HistoryFilter initial;

  const _FilterForm({required this.initial});

  @override
  State<_FilterForm> createState() => _FilterFormState();
}

class _FilterFormState extends State<_FilterForm> {
  late String _from = widget.initial.from?.show ?? '';
  late String _through = widget.initial.through?.show ?? '';
  late String _host = widget.initial.host;
  late String _process = widget.initial.process;
  late String _status = widget.initial.status;
  var _dateError = false;

  DateTime? _parseDay(String raw) {
    if (!RegExp(r'^\d{4}-\d{2}-\d{2}$').hasMatch(raw)) {
      return null;
    }
    final day = DateTime.tryParse(raw);
    return day?.show == raw ? day : null;
  }

  void _save() {
    final from = _parseDay(_from);
    final through = _parseDay(_through);
    if ((_from.isNotEmpty && from == null) ||
        (_through.isNotEmpty && through == null) ||
        (from != null && through != null && through.isBefore(from))) {
      setState(() => _dateError = true);
      return;
    }
    Navigator.of(context).pop(
      _HistoryFilter(
        from: from,
        through: through,
        host: _host.trim(),
        process: _process.trim(),
        status: _status,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    return FormPage(
      title: l.filters,
      saveLabel: l.search,
      onSave: _save,
      error: _dateError ? l.historyDateError : null,
      actions: [
        IconButtonData(
          glyph: AppGlyphs.reset,
          tooltip: l.reset,
          onPressed: () => Navigator.of(context).pop(const _HistoryFilter()),
        ),
      ],
      children: [
        generateSection(
          items: [
            _HistoryTextRow(
              label: l.historyFrom,
              value: _from,
              hint: 'YYYY-MM-DD',
              onChanged: (s) => _from = s.trim(),
              maxLength: 10,
            ),
            _HistoryTextRow(
              label: l.historyThrough,
              value: _through,
              hint: 'YYYY-MM-DD',
              onChanged: (s) => _through = s.trim(),
              maxLength: 10,
            ),
          ],
        ),
        generateSection(
          footer: l.historyMatchHint,
          items: [
            _HistoryTextRow(
              label: '${l.domain} / IP',
              value: _host,
              hint: l.optional,
              onChanged: (s) => _host = s,
              maxLength: TextInputLimits.domain,
            ),
            _HistoryTextRow(
              label: l.process,
              value: _process,
              hint: l.optional,
              onChanged: (s) => _process = s,
              maxLength: TextInputLimits.hostValue,
            ),
            ListItem<String>.options(
              title: Text(l.status),
              options: const ['', 'active', 'closed', 'failed', 'interrupted'],
              value: _status,
              textBuilder: (status) => historyStatusLabel(l, status),
              onChanged: (value) => setState(() => _status = value),
            ),
          ],
        ),
      ],
    );
  }
}

class _HistoryTextRow extends StatelessWidget {
  final String label;
  final String value;
  final String? hint;
  final int maxLength;
  final bool numeric;
  final ValueChanged<String> onChanged;

  const _HistoryTextRow({
    required this.label,
    required this.value,
    this.hint,
    this.numeric = false,
    required this.maxLength,
    required this.onChanged,
  });

  @override
  Widget build(BuildContext context) => FormRow(
    title: label,
    trailing: Semantics(
      label: label,
      child: FormRowTextField(
        initialValue: value,
        hintText: hint,
        keyboardType: numeric ? TextInputType.number : TextInputType.text,
        inputFormatters: numeric
            ? TextInputLimits.digitsOnly(maxLength)
            : TextInputLimits.limit(maxLength),
        autocorrect: false,
        onChanged: onChanged,
      ),
    ),
  );
}

class _RetentionForm extends ConsumerStatefulWidget {
  final RequestHistorySettings initial;

  const _RetentionForm({required this.initial});

  @override
  ConsumerState<_RetentionForm> createState() => _RetentionFormState();
}

class _RetentionFormState extends ConsumerState<_RetentionForm> {
  late String _days = widget.initial.days.toString();
  late String _count = widget.initial.maxRecords.toString();
  String? _error;
  var _saving = false;

  Future<void> _save() async {
    if (_saving) {
      return;
    }
    final l = context.appLocalizations;
    final days = int.tryParse(_days);
    final count = int.tryParse(_count);
    if (days == null ||
        days < 1 ||
        days > 36500 ||
        count == null ||
        count < 0) {
      setState(() => _error = l.historyRetentionError);
      return;
    }
    setState(() {
      _error = null;
      _saving = true;
    });
    try {
      await ref
          .read(requestHistoryRecorderProvider)
          .setSettings(days: days, maxRecords: count);
      if (mounted) {
        Navigator.of(context).pop(true);
      }
    } catch (error) {
      if (mounted) {
        setState(() => _error = userFacingErrorMessage(error, l));
      }
    } finally {
      if (mounted) {
        setState(() => _saving = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    return FormPage(
      title: l.historyRetention,
      onSave: _save,
      saving: _saving,
      error: _error,
      children: [
        generateSection(
          footer: l.historyRetentionHint,
          items: [
            _HistoryTextRow(
              label: l.historyDays,
              value: _days,
              numeric: true,
              maxLength: 5,
              onChanged: (s) => _days = s,
            ),
            _HistoryTextRow(
              label: l.httpCaptureLimit,
              value: _count,
              numeric: true,
              maxLength: 19,
              onChanged: (s) => _count = s,
            ),
          ],
        ),
      ],
    );
  }
}
