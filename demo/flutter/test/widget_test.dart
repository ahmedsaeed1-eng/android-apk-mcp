import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mcp_flutter_demo/main.dart';

void main() {
  testWidgets('Allocation floors at zero as items are reserved', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: AllocationExample()));
    expect(find.text('10 items available'), findsOneWidget);
    for (var i = 0; i < 4; i++) {
      await tester.tap(find.text('Reserve three'));
      await tester.pump();
    }
    expect(find.text('0 items available'), findsOneWidget);
    expect(() => allocationRemainder(-1, 2), throwsArgumentError);
  });
}
