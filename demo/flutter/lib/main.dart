import 'package:flutter/material.dart';

@pragma('vm:never-inline')
int allocationRemainder(int supply, int demand) {
  if (supply < 0 || demand < 0) {
    throw ArgumentError('Supply and demand must be non-negative');
  }
  final delivered = demand <= supply ? demand : supply;
  return supply - delivered;
}

void main() => runApp(
  const MaterialApp(
    debugShowCheckedModeBanner: false,
    home: AllocationExample(),
  ),
);

class AllocationExample extends StatefulWidget {
  const AllocationExample({super.key});

  @override
  State<AllocationExample> createState() => _AllocationExampleState();
}

class _AllocationExampleState extends State<AllocationExample> {
  static const supply = 12;
  int demand = 2;

  @override
  Widget build(BuildContext context) {
    final remaining = allocationRemainder(supply, demand);
    return Scaffold(
      appBar: AppBar(title: const Text('Allocation Fixture')),
      body: Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          spacing: 16,
          children: [
            Text('$remaining items available'),
            FilledButton(
              onPressed: () => setState(() => demand += 3),
              child: const Text('Reserve three'),
            ),
          ],
        ),
      ),
    );
  }
}
